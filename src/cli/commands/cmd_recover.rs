use crate::cli::commands::validators;
use clap::{Arg, Command};

pub fn command() -> Command {
    Command::new("recover")
        .about("Recover a backup whose catalog was lost, from one of its destinations")
        .long_about(
            "Recover a backup from one of its destinations when its catalog is lost, \
             with the host or the configuration directory. Only the name, the \
             destination and the recovery mnemonic are needed: the catalog that the \
             last run published there is read, checked against the mnemonic, and put \
             in place as the backup's catalog, with its key cache.\n\n\
             The destination must hold a catalog that a run or a repair published \
             there. Nothing is written at the destination. The name must be free in \
             the configuration directory.\n\n\
             Stop the former host's scheduled runs before the recovered backup is run \
             or repaired: a backup has one writer. Then run `backup verify <name>` \
             (with --deep to read every blob) before relying on the other \
             destinations.",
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
}
