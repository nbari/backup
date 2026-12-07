use crate::cli::commands::validators;
use clap::{Arg, ArgAction, Command};

pub fn command() -> Command {
    Command::new("verify")
        .about("Check that every stored blob is still in each destination")
        .long_about(
            "Re-check each destination against the catalog: are all content blobs \
             still there, with the size they were stored with? `run` trusts the \
             catalog when deciding what to upload, so blobs deleted or cut short at \
             a destination would otherwise go unnoticed.\n\n\
             With --deep, every copy is read and compared with the hash of the \
             stored blob that the catalog keeps, which also finds a copy whose bytes \
             changed. The hash is of encrypted data: no mnemonic is needed.\n\n\
             With --repair, missing and damaged copies are restored: copied from a \
             destination that still has the blob (the copy is read and compared \
             first, so a damaged one is never passed on), or re-sealed from the \
             source file when no good copy is left. Re-sealing reads the original \
             files and may prompt for the recovery mnemonic.\n\n\
             Only one command changes a backup at a time. If another run, repair or \
             edit is still at work, --repair changes nothing and exits with status \
             75; use --wait to wait for the other one instead. A check without \
             --repair only reads and can run at any time.",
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
                .help("Restore missing and damaged blobs (copy from a healthy destination, else re-seal from source)")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("deep")
                .long("deep")
                .help("Read every copy and compare its bytes with the catalog, not only its size")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("With --repair: where a blob that is too long for memory (over 4 MiB) is kept while it is stored [default: the configuration directory]")
                .requires("repair")
                .value_parser(clap::value_parser!(std::path::PathBuf)),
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

    /// The temporary directory is for a repair: a check keeps no blob.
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
    fn parses_repair_flag() -> anyhow::Result<()> {
        let matches = command().try_get_matches_from(vec!["verify", "demo", "--repair"])?;
        assert!(matches.get_flag("repair"));
        Ok(())
    }
}
