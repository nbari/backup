use crate::{cli::commands::validators, engine::verify::VerifyPart};
use clap::{Arg, ArgAction, Command};

pub fn command() -> Command {
    Command::new("verify")
        .about("Check recorded pack copies and missing chunks at each destination")
        .long_about(
            "Re-check each destination against the catalog: are all recorded packs \
             still there, with the size they were stored with? `run` trusts the \
             catalog when deciding what to upload, so packs deleted or cut short at \
             a destination would otherwise go unnoticed.\n\n\
             With --deep, every copy is read and compared with the hash of the \
             stored pack that the catalog keeps, which also finds a copy whose bytes \
             changed. The hash is of encrypted data: the check does not need your 24 recovery words.\n\n\
             Add --part K/N to read just one part of the packs in full. The pack's name \
             fixes the part of all its copies for a given N. Other packs \
             still get a size check, and published catalogs get the full check in \
             every part. Use decimal numbers with 1 <= K <= N <= 1000. Run all N \
             parts with the same N to cover the backup. No progress is saved. \
             --part 1/1 is the whole deep check. --part conflicts with --repair \
             and --protection.\n\n\
             With --repair, missing chunks are supplied by copying checked packs \
             from healthy destinations or re-sealing matching chunks from the \
             source files. Re-sealing may prompt for the 24 recovery words.\n\n\
             Only one command changes a backup at a time. If another run, repair or \
             edit is still at work, --repair changes nothing and exits with status \
             75; use --wait to wait for the other one instead. A check without \
             --repair only reads and can run at any time.\n\n\
             With --protection, nothing above is checked: each S3 destination is \
             asked what its key is allowed to do there right now, at a few names. \
             Its marker is read first, and nothing is probed where that fails. Then \
             the bucket's default Object Lock retention is read, a delete is sent to \
             four distinct new names, one in each archival directory, and a PUT \
             without the create-only condition to one new name under .tmp/. A probe \
             is refused by a 403 AccessDenied, accepted by a 2xx answer, and could \
             not be probed for any other answer. This writes to the destination: an \
             accepted PUT leaves a 5-byte object under .tmp/ (locked only where the \
             bucket has a default retention), an accepted delete a delete marker at \
             its name on a versioned bucket, a request sent again after a lost answer \
             can leave more than one, and a request whose answer was lost may have \
             taken effect though it is reported as not probed. Do not schedule it. \
             The report says what was sent and how it was answered; the objects \
             that are there are not tried. It takes the \
             catalog's reader lock for a moment, needs no recovery phrase, and does \
             not check a disk. It exits with status 1 when a destination could not \
             be checked.",
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("Print one JSON report to stdout")
                .conflicts_with("protection")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("repair")
                .long("repair")
                .help("Supply missing chunks from healthy packs or from source files")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("deep")
                .long("deep")
                .help("Read copies in full and compare their bytes with the catalog")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("part")
                .long("part")
                .value_name("K/N")
                .help("With --deep, read just part K of N in full and check sizes elsewhere")
                .requires("deep")
                .conflicts_with_all(["repair", "protection"])
                .allow_hyphen_values(true)
                .value_parser(clap::value_parser!(VerifyPart)),
        )
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("With --repair: where the pack plan and packs over 4 MiB are kept [default: the configuration directory]")
                .requires("repair")
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("protection")
                .long("protection")
                .help("Report how the key of each S3 destination was answered at a few new names there (sends deletes and a PUT)")
                .conflicts_with_all(["repair", "deep"])
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("wait")
                .long("wait")
                .help("With --repair: wait for another command that is changing this backup, instead of failing")
                .requires("repair")
                .action(ArgAction::SetTrue),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The temporary directory is for a repair: a check keeps no pack.
    #[test]
    fn temp_dir_goes_with_repair() -> anyhow::Result<()> {
        assert!(
            command()
                .try_get_matches_from(vec!["verify", "t", "--temp-dir", "/mnt/nfs/tmp"])
                .is_err()
        );
        let matches = command().try_get_matches_from(vec![
            "verify",
            "t",
            "--repair",
            "--temp-dir",
            "/mnt/nfs/tmp",
        ])?;
        assert_eq!(
            matches.get_one::<std::path::PathBuf>("temp-dir"),
            Some(&std::path::PathBuf::from("/mnt/nfs/tmp"))
        );
        Ok(())
    }

    #[test]
    fn name_is_required() {
        assert!(command().try_get_matches_from(vec!["verify"]).is_err());
    }

    #[test]
    fn repair_defaults_to_false() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(vec!["verify", "demo"])?;
        assert!(!matches.get_flag("repair"));
        Ok(())
    }

    #[test]
    fn wait_needs_repair() -> anyhow::Result<()> {
        assert!(
            command()
                .try_get_matches_from(vec!["verify", "demo", "--wait"])
                .is_err()
        );

        let matches =
            command().try_get_matches_from(vec!["verify", "demo", "--repair", "--wait"])?;
        assert!(matches.get_flag("wait"));
        Ok(())
    }

    #[test]
    fn deep_goes_with_a_check_and_with_a_repair() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(vec!["verify", "demo"])?;
        assert!(!matches.get_flag("deep"));

        let matches = command().try_get_matches_from(vec!["verify", "demo", "--deep"])?;
        assert!(matches.get_flag("deep") && !matches.get_flag("repair"));

        let matches =
            command().try_get_matches_from(vec!["verify", "demo", "--repair", "--deep"])?;
        assert!(matches.get_flag("deep") && matches.get_flag("repair"));
        Ok(())
    }

    #[test]
    fn a_part_requires_a_deep_read_only_check() -> anyhow::Result<()> {
        use clap::error::ErrorKind;

        let args = ["verify", "demo", "--part", "001/004"];
        let matches = command().try_get_matches_from(args.into_iter().chain(["--deep"]))?;
        let parsed = matches
            .get_one::<VerifyPart>("part")
            .map(ToString::to_string);
        assert_eq!(parsed.as_deref(), Some("1/4"));
        let error = command()
            .try_get_matches_from(args)
            .err()
            .ok_or_else(|| anyhow::anyhow!("accepted a part without --deep"))?;
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        assert!(error.to_string().contains("--deep"));
        for other in ["--repair", "--protection"] {
            let error = command()
                .try_get_matches_from(args.into_iter().chain(["--deep", other]))
                .err()
                .ok_or_else(|| anyhow::anyhow!("accepted a part with {other}"))?;
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
            assert!(error.to_string().contains(other));
        }
        Ok(())
    }

    #[test]
    fn a_part_must_be_in_range_and_decimal() -> anyhow::Result<()> {
        for value in ["1/1", "1/1000", "1000/1000"] {
            command().try_get_matches_from(["verify", "demo", "--deep", "--part", value])?;
        }
        for value in [
            "", "2", "1/", "/1", "1/2/3", "1/0", "0/1", "2/1", "1/1001", "65537/1", "+1/2", "1/+2",
            "-1/2", "1/-2", "1/ 2", "１/２",
        ] {
            let error = command()
                .try_get_matches_from(["verify", "demo", "--deep", "--part", value])
                .err()
                .ok_or_else(|| anyhow::anyhow!("accepted {value:?}"))?;
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(error.to_string().contains("1 <= K <= N <= 1000"));
        }
        Ok(())
    }

    /// A report of protection checks nothing else, and repairs nothing.
    #[test]
    fn protection_goes_alone() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(vec!["verify", "demo", "--protection"])?;
        assert!(matches.get_flag("protection") && !matches.get_flag("repair"));
        for other in ["--repair", "--deep"] {
            assert!(
                command()
                    .try_get_matches_from(vec!["verify", "demo", "--protection", other])
                    .is_err(),
                "{other}"
            );
        }
        Ok(())
    }

    #[test]
    fn parses_repair_flag() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(vec!["verify", "demo", "--repair"])?;
        assert!(matches.get_flag("repair"));
        Ok(())
    }
}
