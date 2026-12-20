use crate::cli::commands::validators;
use clap::{Arg, ArgAction, Command};

pub fn command() -> Command {
    Command::new("new")
        .about("Create a new backup configuration")
        .arg(
            Arg::new("name")
                .help("Name of the backup")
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
                .help("Add a destination to store the backup (path or S3 target); repeatable")
                .value_parser(validators::destination()),
        )
        .arg(validators::s3_retention())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validator_is_alphanumeric() {
        let test_cases = vec![
            ("backup", "test", true),
            ("backup", "test123", true),
            ("backup", "12345", true),
            ("backup", "test!", false),
            ("backup", "test 123", false),
            ("backup", "test@test", false),
            ("backup", "n~", false),
            ("backup", "n", true),
            ("backup", "_", false),
            ("backup", "_A", true),
            ("backup", "Z_", true),
        ];

        for (c, name, should_succeed) in test_cases {
            let cmd = command();

            let m = cmd.try_get_matches_from(vec![c, name]);

            if should_succeed {
                assert!(m.is_ok());
            } else {
                assert!(m.is_err());
            }
        }
    }

    #[test]
    fn to_is_repeatable_and_not_existence_checked() -> anyhow::Result<()> {
        // Destinations need not exist (e.g. an S3 URL or a yet-to-be-created path).
        let matches = command().try_get_matches_from(vec![
            "new",
            "demo",
            "-t",
            "/mnt/a",
            "--to",
            "s3://bucket/x",
        ])?;
        let dests: Vec<&String> = matches
            .get_many::<String>("to")
            .unwrap_or_default()
            .collect();
        assert_eq!(dests, vec!["/mnt/a", "s3://bucket/x"]);
        Ok(())
    }

    #[test]
    fn s3_retention_takes_a_target_a_mode_and_whole_days_from_one_to_365() -> anyhow::Result<()> {
        let given =
            |args: &[&str]| -> anyhow::Result<Vec<(String, crate::storage::retention::Retention)>> {
                let mut all = vec!["new", "demo"];
                all.extend_from_slice(args);
                validators::s3_retention_requests(&command().try_get_matches_from(all)?)
            };
        let both = given(&[
            "--s3-retention",
            "s3://bucket/a",
            "compliance",
            "1",
            "--s3-retention",
            "s3://bucket/b",
            "GOVERNANCE",
            "365",
        ])?;
        assert_eq!(
            both.iter()
                .map(|(target, retention)| (
                    target.as_str(),
                    retention.mode_tag(),
                    retention.days()
                ))
                .collect::<Vec<_>>(),
            [
                ("s3://bucket/a", "COMPLIANCE", 1),
                ("s3://bucket/b", "GOVERNANCE", 365)
            ]
        );
        for refused in [
            ["s3://bucket/a", "compliance", "0"],
            ["s3://bucket/a", "compliance", "366"],
            ["s3://bucket/a", "compliance", "1.5"],
            ["s3://bucket/a", "compliance", "-1"],
            ["s3://bucket/a", "forever", "5"],
            ["s3://bucket/a", "", "5"],
        ] {
            let args = ["--s3-retention", refused[0], refused[1], refused[2]];
            assert!(given(&args).is_err(), "{refused:?}");
        }
        assert!(
            command()
                .try_get_matches_from([
                    "new",
                    "demo",
                    "--s3-retention",
                    "s3://bucket/a",
                    "compliance"
                ])
                .is_err(),
            "a mode and days are both needed"
        );
        Ok(())
    }
}
