use crate::cli::commands::validators;
use clap::{Arg, ArgMatches, Command, error::ErrorKind};

pub fn command() -> Command {
    Command::new("recover")
        .about("Recover a backup whose catalog was lost, from one of its destinations")
        .long_about(
            "Recover a backup from one of its destinations when its catalog is lost, \
             with the host or the configuration directory.\n\n\
             For founding recovery, give the name and destination, then enter the \
             24 founding recovery words. These authenticate the selected publication.\n\n\
             To recover as an added recipient, also give the backup reference with \
             --reference, then enter your own 24 words. The reference identifies the backup; \
             the authenticated manifest carries your grant. The founder starts a new writer \
             term, a co-owner keeps the admitted term, and a reader gets no writer file. \
             Confirm each added recipient before retaining access.\n\n\
             The destination must hold a catalog that a run or a repair published \
             there. Nothing is written at the destination. The name must be free in \
             the configuration directory.\n\n\
             Before anything is installed, what is about to be trusted is printed: \
             the catalog generation, its latest version and when that version was \
             completed (by the backup host's clock), and what each other destination \
             on record shows. Nothing proves it is the newest catalog: a destination \
             can show an older one. It is installed only when `yes` is typed on the \
             terminal, or without asking when the generation given with --at-least \
             (one that `run` or `verify` printed while the backup was healthy) is \
             reached; below it nothing is installed. --exactly uses the catalog named \
             by a code printed by a healthy run or verify, without asking for confirmation. \
             Another destination on record that holds a newer catalog refuses the recovery \
             unless --generation or --exactly is given.\n\n\
             Stop the former host's scheduled runs before the recovered backup is run \
             or repaired: a backup has one writer. Then run `backup verify <name>` \
             (with --deep to read every pack) before relying on the other \
             destinations, and before the first prune.",
        )
        .arg(
            Arg::new("name")
                .help("Name to recover the backup under")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("from")
                .long("from")
                .value_name("DESTINATION")
                .help(
                    "The destination to recover from: the path it is mounted at now, or its S3 \
                     target (s3://host/bucket/prefix)",
                )
                .required(true)
                .value_parser(validators::destination()),
        )
        .arg(
            Arg::new("generation")
                .long("generation")
                .value_name("N")
                .help("Recover from the catalog of this publication instead of the latest one")
                .value_parser(clap::value_parser!(u64).range(1..)),
        )
        .arg(
            Arg::new("at-least")
                .long("at-least")
                .value_name("GENERATION")
                .help(
                    "Refuse a catalog below this generation (one that `run` or `verify` \
                     printed while the backup was healthy); install one that reaches it \
                     without asking",
                )
                .value_parser(clap::value_parser!(u64).range(1..)),
        )
        .arg(
            Arg::new("reference")
                .long("reference")
                .value_name("REFERENCE")
                .help(
                    "Recover as a recipient: the backup reference you were given with your \
                     phrase (backup-ref-...). It names the backup and commits to its keys, so \
                     a destination that offers another backup's keys is refused. Without it, \
                     the founding phrase is used",
                ),
        )
        .arg(exactly())
}

fn exactly() -> Arg {
    Arg::new("exactly")
        .long("exactly")
        .value_name("CODE")
        .help("Use only the catalog named by this code (backup-catalog-...), without asking for confirmation")
        .conflicts_with_all(["generation", "at-least"])
        .requires("from")
}

pub(super) fn read_from(command: Command) -> Command {
    command
        .arg(Arg::new("from").long("from").value_name("DESTINATION")
            .help("Read a published catalog from this destination without installing it. Asks for the recovery phrase")
            .value_parser(validators::destination()))
        .arg(Arg::new("generation").long("generation").value_name("N")
            .help("Read this catalog generation instead of the latest")
            .value_parser(clap::value_parser!(u64).range(1..))
            .requires("from"))
        .arg(Arg::new("at-least").long("at-least").value_name("GENERATION")
            .help("Refuse a catalog below this generation. Use one that reaches it without asking for confirmation")
            .value_parser(clap::value_parser!(u64).range(1..))
            .requires("from"))
        .arg(exactly())
        .arg(Arg::new("reference").long("reference").value_name("REFERENCE")
            .help("Use a recipient's phrase and backup reference (backup-ref-...) instead of the founding phrase")
            .requires("from"))
}

/// The error of a `recover` command line that asks for a generation below
/// the one it must reach: none for any other command line.
#[must_use]
pub fn conflict(matches: &ArgMatches) -> Option<clap::Error> {
    let (name, recover) = matches
        .subcommand()
        .filter(|(name, _)| matches!(*name, "recover" | "restore" | "view"))?;
    let asked = recover.get_one::<u64>("generation")?;
    let least = recover.get_one::<u64>("at-least")?;
    (asked < least).then(|| {
        let (mut command, verb) = match name {
            "restore" => (super::cmd_restore::command(), "used"),
            "view" => (super::cmd_view::command(), "used"),
            _ => (command(), "installed"),
        };
        command.error(
            ErrorKind::ArgumentConflict,
            format!(
                "--generation {asked} is below --at-least {least}: nothing below the \
                 generation given with --at-least is {verb}"
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_destination_is_needed() -> anyhow::Result<()> {
        assert!(
            command()
                .try_get_matches_from(vec!["recover", "t"])
                .is_err()
        );
        let matches = command().try_get_matches_from(vec!["recover", "t", "--from", "/mnt/a"])?;
        assert_eq!(
            matches.get_one::<String>("from").map(String::as_str),
            Some("/mnt/a")
        );
        assert_eq!(matches.get_one::<u64>("generation"), None);
        assert_eq!(matches.get_one::<String>("reference"), None);
        let matches = command().try_get_matches_from(vec![
            "recover",
            "t",
            "--from",
            "/mnt/a",
            "--reference",
            "backup-ref-00",
        ])?;
        assert_eq!(
            matches.get_one::<String>("reference").map(String::as_str),
            Some("backup-ref-00")
        );
        let matches = command().try_get_matches_from(vec![
            "recover",
            "t",
            "--from",
            "/mnt/a",
            "--generation",
            "4",
        ])?;
        assert_eq!(matches.get_one::<u64>("generation"), Some(&4));
        assert!(
            command()
                .try_get_matches_from(vec!["recover", "t", "--from", "/a", "--generation", "0"])
                .is_err()
        );
        Ok(())
    }

    /// `--at-least` takes a generation; a generation asked for below it is a
    /// usage error (status 2), one at or above it is not.
    #[test]
    fn a_generation_below_at_least_is_a_usage_error() -> anyhow::Result<()> {
        let parsed = |args: &[&str]| {
            Command::new("backup")
                .subcommand(command())
                .try_get_matches_from(
                    ["backup", "recover", "t", "--from", "/a"]
                        .iter()
                        .chain(args),
                )
        };
        let matches = parsed(&["--at-least", "42"])?;
        let (_, recover) = matches
            .subcommand()
            .ok_or_else(|| anyhow::anyhow!("no command"))?;
        assert_eq!(recover.get_one::<u64>("at-least"), Some(&42));
        assert!(conflict(&matches).is_none());
        assert!(conflict(&parsed(&["--at-least", "42", "--generation", "42"])?).is_none());
        let err = conflict(&parsed(&["--at-least", "42", "--generation", "38"])?)
            .ok_or_else(|| anyhow::anyhow!("a generation below --at-least was taken"))?;
        assert_eq!(err.exit_code(), 2);
        assert!(parsed(&["--at-least", "0"]).is_err());
        Ok(())
    }

    #[test]
    fn exactly_requires_from_and_conflicts_with_other_selections() -> anyhow::Result<()> {
        for command in [
            command(),
            super::super::cmd_restore::command(),
            super::super::cmd_view::command(),
        ] {
            let name = command.get_name();
            let exact = ["--exactly", "backup-catalog-1-00"];
            let mut base = vec![name, "t"];
            if name == "restore" {
                base.extend(["--into", "/out"]);
            }
            let from = || base.iter().copied().chain(["--from", "/a"]);
            command.clone().try_get_matches_from(from().chain(exact))?;
            for conflict in ["--generation", "--at-least"] {
                let error = command
                    .clone()
                    .try_get_matches_from(from().chain(exact).chain([conflict, "1"]))
                    .err()
                    .ok_or_else(|| anyhow::anyhow!("{name} allowed --exactly with {conflict}"))?;
                assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{error}");
            }
            let error = command
                .clone()
                .try_get_matches_from(base.iter().copied().chain(exact))
                .err()
                .ok_or_else(|| anyhow::anyhow!("{name} allowed --exactly without --from"))?;
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument, "{error}");
        }
        Ok(())
    }
}
