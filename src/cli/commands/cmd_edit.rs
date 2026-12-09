use crate::cli::commands::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::path::PathBuf;

pub fn command() -> Command {
    Command::new("edit")
        .about("Edit a backup configuration (add or remove directories, files and destinations)")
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::path::PathBuf;

    fn matches_for(args: &[&str]) -> Result<clap::ArgMatches> {
        Ok(command().try_get_matches_from(args)?)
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
}
