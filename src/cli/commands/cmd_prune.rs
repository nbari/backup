use super::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::{path::PathBuf, time::Duration};

pub fn command() -> Command {
    let mut command = Command::new("prune")
        .about("Remove expired versions and reclaim their space (preview with --dry-run)")
        .arg(
            Arg::new("name")
                .help("Name of the backup")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        );
    for (flag, help) in [
        ("keep-last", "Keep the N most recently completed versions"),
        (
            "keep-hourly",
            "Keep the newest version in each of N occupied UTC hours",
        ),
        (
            "keep-daily",
            "Keep the newest version in each of N occupied UTC days",
        ),
        (
            "keep-weekly",
            "Keep the newest version in each of N occupied UTC ISO weeks",
        ),
        (
            "keep-monthly",
            "Keep the newest version in each of N occupied UTC months",
        ),
        (
            "keep-yearly",
            "Keep the newest version in each of N occupied UTC years",
        ),
    ] {
        command = command.arg(
            Arg::new(flag)
                .long(flag)
                .value_name("N")
                .help(help)
                .default_value("0")
                .value_parser(value_parser!(u64)),
        );
    }
    command
        .arg(
            Arg::new("keep-within")
                .long("keep-within")
                .value_name("DURATION")
                .help("Keep versions completed within a positive duration (s, m, h, d, or w)")
                .value_parser(duration),
        )
        .arg(
            Arg::new("min-dead-percent")
                .long("min-dead-percent")
                .value_name("PERCENT")
                .help("Dead byte percentage above which mixed packs qualify for repacking")
                .default_value("50")
                .value_parser(value_parser!(u8).range(0..=100)),
        )
        .arg(
            Arg::new("max-repack")
                .long("max-repack")
                .value_name("BYTES")
                .help("Total input bytes allowed for repacking at or below the dead byte threshold")
                .default_value("0")
                .value_parser(value_parser!(u64)),
        )
        .arg(
            Arg::new("s3-admin-config")
                .long("s3-admin-config")
                .value_name("FILE")
                .help("Private s3m config with a separate key for S3 prune")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("deep")
                .long("deep")
                .help("Check the digest of every pack used to prove retention")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("wait")
                .long("wait")
                .help("Wait for another writer to release the backup lock")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .help("List expired versions and recorded work without changing the backup")
                .action(ArgAction::SetTrue),
        )
}

fn duration(value: &str) -> Result<Duration, &'static str> {
    const INVALID: &str = "use a positive integer followed by s, m, h, d, or w";
    let Some((&unit, digits)) = value.as_bytes().split_last() else {
        return Err(INVALID);
    };
    let scale = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        b'w' => 604_800,
        _ => return Err(INVALID),
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(INVALID);
    }
    value
        .get(..digits.len())
        .and_then(|digits| digits.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .and_then(|n| n.checked_mul(scale))
        .map(Duration::from_secs)
        .ok_or(INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{actions::Action, dispatch::cmd_prune::dispatch};
    use anyhow::{Context, Result};

    const COUNTS: [&str; 6] = [
        "--keep-last",
        "--keep-hourly",
        "--keep-daily",
        "--keep-weekly",
        "--keep-monthly",
        "--keep-yearly",
    ];

    #[test]
    fn prune_flags_apply_defaults_and_pass_explicit_values_to_the_action() -> Result<()> {
        let defaults = dispatch(&command().try_get_matches_from(["prune", "t"])?)?;
        let Action::Prune {
            policy,
            min_dead_percent,
            max_repack,
            s3_admin_config,
            deep,
            wait,
            dry_run,
            ..
        } = defaults
        else {
            return Err(anyhow::anyhow!("Expected prune action"));
        };
        assert_eq!(
            [
                policy.last,
                policy.hourly,
                policy.daily,
                policy.weekly,
                policy.monthly,
                policy.yearly
            ],
            [0; 6]
        );
        assert_eq!(policy.within, None);
        assert_eq!((min_dead_percent, max_repack, dry_run), (50, 0, false));

        assert!(s3_admin_config.is_none());
        assert!(!wait);
        assert!(!deep);

        let mut args = vec![
            "prune",
            "t",
            "--min-dead-percent",
            "100",
            "--max-repack",
            "123",
            "--keep-within",
            "2w",
            "--dry-run",
            "--s3-admin-config",
            "private.yml",
            "--wait",
            "--deep",
        ];
        for (flag, n) in COUNTS.into_iter().zip(["1", "2", "3", "4", "5", "6"]) {
            args.extend([flag, n]);
        }
        let explicit = dispatch(&command().try_get_matches_from(args)?)?;
        let Action::Prune {
            policy,
            min_dead_percent,
            max_repack,
            s3_admin_config,
            deep,
            wait,
            dry_run,
            ..
        } = explicit
        else {
            return Err(anyhow::anyhow!("Expected prune action"));
        };
        assert_eq!(
            [
                policy.last,
                policy.hourly,
                policy.daily,
                policy.weekly,
                policy.monthly,
                policy.yearly
            ],
            [1, 2, 3, 4, 5, 6]
        );
        assert_eq!(policy.within, Some(Duration::from_hours(336)));
        assert_eq!((min_dead_percent, max_repack, dry_run), (100, 123, true));
        assert_eq!(s3_admin_config, Some(PathBuf::from("private.yml")));
        assert!(wait);
        assert!(deep);
        Ok(())
    }

    #[test]
    fn prune_rejects_invalid_flags() {
        for flag in COUNTS
            .into_iter()
            .chain(["--max-repack", "--min-dead-percent"])
        {
            for value in ["-1", "1.5", "18446744073709551616"] {
                assert!(
                    command()
                        .try_get_matches_from(["prune", "t", flag, value])
                        .is_err(),
                    "{flag} {value}"
                );
            }
        }
        for value in [
            "",
            "0s",
            "-1d",
            "+1d",
            "1.5h",
            "1",
            "1M",
            "1h30m",
            "1 h",
            "1w ",
            "18446744073709551616s",
            "18446744073709551615w",
        ] {
            assert!(
                command()
                    .try_get_matches_from(["prune", "t", "--keep-within", value])
                    .is_err(),
                "{value:?}"
            );
        }
        assert!(
            command()
                .try_get_matches_from(["prune", "t", "--min-dead-percent", "101"])
                .is_err()
        );
        assert!(command().try_get_matches_from(["prune"]).is_err());
    }

    #[test]
    fn prune_accepts_fixed_duration_units_and_unsigned_limits() -> Result<()> {
        for (value, seconds) in [
            ("1s", 1),
            ("1m", 60),
            ("1h", 3_600),
            ("1d", 86_400),
            ("1w", 604_800),
            ("18446744073709551615s", u64::MAX),
        ] {
            let parsed = command().try_get_matches_from(["prune", "t", "--keep-within", value])?;
            assert_eq!(
                parsed.get_one("keep-within"),
                Some(&Duration::from_secs(seconds))
            );
        }
        let parsed = command().try_get_matches_from([
            "prune",
            "t",
            "--keep-last",
            "0",
            "--min-dead-percent",
            "0",
            "--max-repack",
            "18446744073709551615",
        ])?;
        assert_eq!(
            *parsed
                .get_one::<u64>("keep-last")
                .context("Missing count")?,
            0
        );
        assert_eq!(
            *parsed
                .get_one::<u8>("min-dead-percent")
                .context("Missing percent")?,
            0
        );
        assert_eq!(
            *parsed
                .get_one::<u64>("max-repack")
                .context("Missing byte limit")?,
            u64::MAX
        );
        Ok(())
    }
}
