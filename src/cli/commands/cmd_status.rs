use super::validators;
use clap::{Arg, ArgAction, Command};
use std::time::Duration;

pub fn command() -> Command {
    Command::new("status")
        .about("Tell whether the latest version is sealed at every destination")
        .long_about(
            "Report the catalog record of the latest completed \
             version, and for each destination what it holds, what is sealed there, what \
             is still owed and what the catalog has on record of trouble there (pack \
             writes not confirmed, conflicts, refused deletes, a withdrawn credit).\n\n\
             The backup is ok when there is a completed version, at least one destination \
             is configured, the version is sealed at every configured destination, no \
             destination is refused for its path (a disk whose path looks like an S3 \
             target), no destination's credit lacks its record of the published catalog \
             (run `backup verify` then), no destination's published catalog is to be \
             replaced by a fresh one (told on every call until a fresh one is \
             acknowledged), the latest version has no torn files, unreadable paths or missing source mounts, \
             it is not dated more than five minutes ahead of the clock, \
             and, with --max-age, it completed no longer ago than that.\n\n\
             With --max-read-age, each pack copy that counts must have been read in full within \
             the limit; one that waits for its removal is left out. For a copy never read in full, the limit starts when it was stored. \
             An unknown storage date then fails the check.\n\n\
             A rotated disk that is away does not seal the latest version: with \
             --allow-behind, a destination (enrolled and not detached, a disk or an S3 \
             one) that does not seal it is no reason while the newest version it seals \
             completed no longer ago than the duration given, is not dated more than five \
             minutes ahead of the clock, and another destination seals the latest. A \
             destination that seals nothing, or only something older, is still a reason, \
             told with that version and its age; so is a disk that died and never comes \
             back, once the duration is past. The flag waives that reason only: every \
             other reason of the destination stays.\n\n\
             The command exits with status 0 when it is ok and 1 when it is not, after the reasons (also on \
             standard error); 1 when the backup is missing or its catalog cannot be read, \
             2 on a wrong command line, 75 while another command holds the catalog \
             exclusively (bringing it to a newer format, or finishing a rollback). \
             With --json, standard output is empty on such an error.\n\n\
             Space warnings come from a local filesystem check or an S3 byte limit. \
             They are separate from the backup verdict. The command closes the catalog \
             and releases its reader lock before checking disks, with a single two-second \
             deadline. It contacts no bucket, does not ask for your 24 recovery words and takes no writer lock. \
             During a run it tells what that run has committed. As the first reader it can \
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
            Arg::new("losses")
                .long("losses")
                .help("List every kept version and path with a given-up chunk in its contents or attributes")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("max-age")
                .long("max-age")
                .value_name("DURATION")
                .help("Not ok when the latest version completed longer ago (s, m, h, d, or w)")
                .value_parser(validators::duration),
        )
        .arg(
            Arg::new("max-read-age")
                .long("max-read-age")
                .value_name("DURATION")
                .help("Limit time since each pack's last full read, or storage if never read (s, m, h, d, or w)")
                .value_parser(validators::duration),
        )
        .arg(super::validators::s3_limit())
        .arg(
            Arg::new("allow-behind")
                .long("allow-behind")
                .value_name("DURATION")
                .help("A destination may lag the latest version while the newest it seals is no older (s, m, h, d, or w), for rotated disks")
                .value_parser(validators::duration),
        )
}

/// The limit `--max-age` gives, if any.
pub fn max_age(matches: &clap::ArgMatches) -> Option<Duration> {
    matches.get_one::<Duration>("max-age").copied()
}

/// How far behind `--allow-behind` lets a destination be, if at all.
pub fn allow_behind(matches: &clap::ArgMatches) -> Option<Duration> {
    matches.get_one::<Duration>("allow-behind").copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn help_explains_that_the_disk_probe_follows_the_catalog_read() {
        let help = command().render_long_help().to_string();
        assert!(
            help.contains("releases its reader lock before checking disks"),
            "{help}"
        );
        assert!(help.contains("two-second"), "{help}");
    }

    #[test]
    fn name_is_required_and_flags_default_off() -> Result<()> {
        assert!(command().try_get_matches_from(["status"]).is_err());
        let matches = command().try_get_matches_from(["status", "t"])?;
        assert!(!matches.get_flag("json"));
        assert_eq!(max_age(&matches), None);
        assert_eq!(allow_behind(&matches), None);
        Ok(())
    }

    #[test]
    fn allow_behind_takes_a_duration() -> Result<()> {
        let matches = command().try_get_matches_from(["status", "t", "--allow-behind", "8d"])?;
        assert_eq!(allow_behind(&matches), Some(Duration::from_hours(8 * 24)));
        assert_eq!(max_age(&matches), None);
        assert!(
            command()
                .try_get_matches_from(["status", "t", "--allow-behind", "8"])
                .is_err()
        );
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
