use crate::cli::commands::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::path::PathBuf;

/// The arguments a change of recipients cannot be given with: it is a
/// command of its own.
const NOT_WITH_RECIPIENTS: [&str; 14] = [
    "directory",
    "file",
    "to",
    "rm-dir",
    "rm-file",
    "rm-to",
    "rm-id",
    "s3-retention",
    "clear-s3-retention",
    "size-limit",
    "clear-size-limit",
    "label",
    "pin",
    "unpin",
];

/// What `edit --help` says: the recipients and what they can do.
const LONG_ABOUT: &str = "Edit a backup configuration: add or remove directories, files, destinations and \
             recipients. Without a change, show the configuration, the recipients and the \
             backup reference.\n\n\
             A recipient added here is a co-owner of the backup: with their own phrase and \
             the backup reference, they can recover the catalog from a destination and \
             restore, and they hold the keys that name content and authenticate catalogs, with \
             which they can also run the backup, publish its catalog and add \
             recipients. Only the founding words authorize removing a co-owner. A backup has at most 16 recipients, the founding one included.\n\n\
             --add-recipient takes the line `backup recipient` printed on the recipient's own \
             machine, and asks for the phrase of an active co-owner (yours), never theirs. \
             Every live session key is wrapped to them; no pack object is sent again. They can \
             recover from a destination once a fresh catalog publication succeeds there. \
             `backup run`, `backup verify --repair` or a live `backup prune` can publish it. \
             Send them only the backup reference; they keep their own phrase.\n\n\
             --rm-recipient stops giving that recipient new keys. Removing is not revocation: \
             it can still read what it could before, and it keeps its keys for old \
             catalogs. A separate backup made with a new phrase has different keys; it \
             does not invalidate old keys or copies. The founding recipient cannot be \
             removed.\n\n\
             A change of recipients that is stopped goes on when the same command is given \
             again.";

pub fn command() -> Command {
    Command::new("edit")
        .about(
            "Edit a backup configuration (add or remove directories, files, destinations and \
             recipients)",
        )
        .long_about(LONG_ABOUT)
        .arg(
            Arg::new("name")
                .help("Name of the backup configuration")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("directory")
                .action(ArgAction::Append)
                .short('d')
                .long("dir")
                .help("Add a directory to the backup (repeatable)")
                .value_parser(validators::is_dir()),
        )
        .arg(
            Arg::new("file")
                .action(ArgAction::Append)
                .short('f')
                .long("file")
                .help("Add a file to the backup (repeatable)")
                .value_parser(validators::is_file()),
        )
        .arg(
            Arg::new("to")
                .action(ArgAction::Append)
                .short('t')
                .long("to")
                .help("Add a destination (path or S3 target) (repeatable)")
                .value_parser(validators::destination()),
        )
        .arg(
            Arg::new("rm-dir")
                .action(ArgAction::Append)
                .long("rm-dir")
                .help("Remove a configured directory (path need not exist)")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("rm-file")
                .action(ArgAction::Append)
                .long("rm-file")
                .help("Remove a configured file (path need not exist)")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("rm-to")
                .action(ArgAction::Append)
                .long("rm-to")
                .help("Remove a configured destination (the record of what it holds goes with it)")
                .value_parser(validators::removed_destination()),
        )
        .arg(
            Arg::new("rm-id")
                .action(ArgAction::Append)
                .long("rm-id")
                .value_name("NUMBER")
                .help(
                    "Remove a configured destination by its number, as shown for one whose \
                     target is not shown (\"S3 destination #3\")",
                )
                .value_parser(value_parser!(i64).range(1..)),
        )
        .arg(validators::s3_retention())
        .arg(validators::clear_s3_retention())
        .args(setting_args())
        .arg(
            Arg::new("add-recipient")
                .long("add-recipient")
                .value_name("RECIPIENT")
                .help(
                    "Add a recipient by the line `backup recipient` printed for them \
                     (backup-recipient-...); asks for the phrase of an active co-owner",
                )
                .conflicts_with_all(NOT_WITH_RECIPIENTS)
                .conflicts_with("rm-recipient"),
        )
        .arg(
            Arg::new("rm-recipient")
                .long("rm-recipient")
                .value_name("RECIPIENT")
                .help(
                    "Stop giving a recipient new keys, by their line (backup-recipient-...); \
                     this is not revocation",
                )
                .conflicts_with_all(NOT_WITH_RECIPIENTS),
        )
}

fn setting_args() -> [Arg; 5] {
    [
        Arg::new("label")
            .long("label")
            .value_names(["VERSION", "TEXT"])
            .num_args(2)
            .action(ArgAction::Append)
            .help("Set a version's label. Empty text clears it"),
        Arg::new("pin")
            .long("pin")
            .value_name("VERSION")
            .value_parser(value_parser!(i64).range(1..))
            .action(ArgAction::Append)
            .help("Keep a version through prune"),
        Arg::new("unpin")
            .long("unpin")
            .value_name("VERSION")
            .value_parser(value_parser!(i64).range(1..))
            .action(ArgAction::Append)
            .help("Allow prune to remove this version again"),
        Arg::new("size-limit")
            .long("size-limit")
            .value_names(["DESTINATION", "BYTES"])
            .num_args(2)
            .action(ArgAction::Append)
            .help("Save a warning limit for a destination number (bytes or K, M, G, T)"),
        Arg::new("clear-size-limit")
            .long("clear-size-limit")
            .value_name("DESTINATION")
            .value_parser(value_parser!(i64).range(1..))
            .action(ArgAction::Append)
            .help("Clear the saved warning limit for a destination number"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::path::PathBuf;

    fn matches_for(args: &[&str]) -> Result<clap::ArgMatches> {
        Ok(command().try_get_matches_from(args)?)
    }

    /// A change of recipients is a command of its own: given with another
    /// change, or both at once, it is a usage error.
    #[test]
    fn a_change_of_recipients_stands_alone() -> Result<()> {
        let matches = matches_for(&["edit", "demo", "--add-recipient", "backup-recipient-00"])?;
        assert_eq!(
            matches
                .get_one::<String>("add-recipient")
                .map(String::as_str),
            Some("backup-recipient-00")
        );
        matches_for(&["edit", "demo", "--rm-recipient", "backup-recipient-00"])?;
        for args in [
            vec!["edit", "demo", "--add-recipient", "r", "--to", "/mnt/a"],
            vec!["edit", "demo", "--rm-recipient", "r", "--rm-id", "3"],
            vec![
                "edit",
                "demo",
                "--add-recipient",
                "r",
                "--rm-recipient",
                "s",
            ],
        ] {
            let err = command()
                .try_get_matches_from(&args)
                .err()
                .ok_or_else(|| anyhow::anyhow!("{args:?} was taken"))?;
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        Ok(())
    }

    #[test]
    fn name_is_required() {
        assert!(command().try_get_matches_from(vec!["edit"]).is_err());
    }

    #[test]
    fn rm_flags_accept_nonexistent_paths() -> Result<()> {
        let matches = matches_for(&[
            "edit",
            "demo",
            "--rm-dir",
            "/gone/dir",
            "--rm-file",
            "/gone/file.txt",
        ])?;

        let rm_dirs: Vec<&PathBuf> = matches
            .get_many::<PathBuf>("rm-dir")
            .unwrap_or_default()
            .collect();
        let rm_files: Vec<&PathBuf> = matches
            .get_many::<PathBuf>("rm-file")
            .unwrap_or_default()
            .collect();

        assert_eq!(rm_dirs, vec![&PathBuf::from("/gone/dir")]);
        assert_eq!(rm_files, vec![&PathBuf::from("/gone/file.txt")]);
        Ok(())
    }

    #[test]
    fn add_flags_append() -> Result<()> {
        // "." exists, so the directory validator passes.
        let matches = matches_for(&["edit", "demo", "-d", ".", "-d", "."])?;
        let count = matches
            .get_many::<PathBuf>("directory")
            .unwrap_or_default()
            .count();
        assert_eq!(count, 2);
        Ok(())
    }

    #[test]
    fn destination_add_and_remove_parse() -> Result<()> {
        let matches = matches_for(&[
            "edit",
            "demo",
            "-t",
            "/mnt/a",
            "--to",
            "s3://bucket/x",
            "--rm-to",
            "/old",
        ])?;
        let add: Vec<&String> = matches
            .get_many::<String>("to")
            .unwrap_or_default()
            .collect();
        let rm: Vec<&String> = matches
            .get_many::<String>("rm-to")
            .unwrap_or_default()
            .collect();
        assert_eq!(add, vec!["/mnt/a", "s3://bucket/x"]);
        assert_eq!(rm, vec!["/old"]);
        Ok(())
    }

    #[test]
    fn a_retention_is_not_given_with_a_change_of_recipients_and_can_be_cleared() -> Result<()> {
        let matches = matches_for(&[
            "edit",
            "demo",
            "--s3-retention",
            "s3://bucket/a",
            "compliance",
            "30",
            "--clear-s3-retention",
            "s3://bucket/b",
        ])?;
        assert_eq!(
            matches
                .get_many::<String>("clear-s3-retention")
                .map(|values| values.cloned().collect::<Vec<_>>()),
            Some(vec!["s3://bucket/b".to_string()])
        );
        for option in [
            vec!["--s3-retention", "s3://bucket/a", "compliance", "30"],
            vec!["--clear-s3-retention", "s3://bucket/a"],
        ] {
            let mut args = vec!["edit", "demo", "--add-recipient", "r"];
            args.extend(option);
            let err = command()
                .try_get_matches_from(&args)
                .err()
                .ok_or_else(|| anyhow::anyhow!("{args:?} was taken"))?;
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
        Ok(())
    }
}
