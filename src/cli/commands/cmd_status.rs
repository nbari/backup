use super::validators;
use clap::{Arg, ArgAction, Command};
use std::time::Duration;

pub fn command() -> Command {
    Command::new("status")
        .about("Tell whether the latest version is sealed at every destination")
        .long_about(
            "Tell where a backup stands, from its catalog alone: the latest completed \
             version, and for each destination what it holds, what is sealed there, what \
             is still owed and what the catalog has on record of trouble there (pack \
             writes not confirmed, conflicts, refused deletes, a withdrawn credit).\n\n\
             The backup is ok when there is a completed version, at least one destination \
             is configured, the version is sealed at every configured destination, no \
             destination is refused for its path (a disk whose path looks like an S3 \
             target), no destination's credit lacks its record of the published catalog \
             (run `backup verify` then), no destination's published catalog is to be \
             replaced by a fresh one (told on every call until a fresh one is \
             acknowledged), it is not dated more than five minutes ahead of the clock, \
             and, with --max-age, it completed no longer ago than that. The command exits \
             with status 0 when it is ok and 1 when it is not, after the reasons (also on \
             standard error); 1 when the backup is missing or its catalog cannot be read, \
             2 on a wrong command line, 75 while another command brings the catalog to a \
             newer format. With --json, standard output is empty on such an error.\n\n\
             It only reads the catalog: it opens no destination, asks for no mnemonic, \
             leaves the catalog and the key cache as they are, takes no writer lock (a \
             migration waits for it as for any reader), and can run while a run is at \
             work (it tells what that run has committed). As the first reader it can \
             create the empty readers' lock file (NAME.read) and SQLite's side files \
             beside the catalog.",
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("Print one JSON object for monitoring")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("max-age")
                .long("max-age")
                .value_name("DURATION")
                .help("Not ok when the latest version completed longer ago (s, m, h, d, or w)")
                .value_parser(validators::duration),
        )
}

/// The limit `--max-age` gives, if any.
pub fn max_age(matches: &clap::ArgMatches) -> Option<Duration> {
    matches.get_one::<Duration>("max-age").copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn name_is_required_and_flags_default_off() -> Result<()> {
        assert!(command().try_get_matches_from(["status"]).is_err());
        let matches = command().try_get_matches_from(["status", "t"])?;
        assert!(!matches.get_flag("json"));
        assert_eq!(max_age(&matches), None);
        Ok(())
    }

    #[test]
    fn max_age_takes_the_durations_prune_takes() -> Result<()> {
        for (value, seconds) in [("90m", 5_400), ("36h", 129_600), ("2d", 172_800)] {
            let matches =
                command().try_get_matches_from(["status", "t", "--json", "--max-age", value])?;
            assert!(matches.get_flag("json"));
            assert_eq!(max_age(&matches), Some(Duration::from_secs(seconds)));
        }
        for value in ["0h", "36", "1.5d", "-1d"] {
            assert!(
                command()
                    .try_get_matches_from(["status", "t", "--max-age", value])
                    .is_err(),
                "{value}"
            );
        }
        Ok(())
    }
}
