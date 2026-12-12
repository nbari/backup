use super::validators;
use clap::{Arg, ArgAction, Command};

pub fn command() -> Command {
    Command::new("run")
        .about("Run backup")
        .long_about(
            "Run backup\n\n\
             Only one command changes a backup at a time. If another run, repair or \
             edit is still at work, this run changes nothing and exits with status \
             75, so a scheduled run that overlaps the previous one can be told from \
             a failed run (status 1). Use --wait to wait for the other one instead.",
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .value_parser(validators::is_alphanumeric())
                .required(true),
        )
        .arg(
            Arg::new("gitignore")
                .long("gitignore")
                .help("Also apply .gitignore rules while scanning")
                .conflicts_with("no-ignore")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-ignore")
                .long("no-ignore")
                .help("Do not apply .backupignore or .gitignore rules")
                .conflicts_with("gitignore")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .help("Do not create the backup, only show what would be done")
                .action(ArgAction::SetTrue),
        )
        .args(cache_args())
        .arg(
            Arg::new("accept-unmounted")
                .long("accept-unmounted")
                .value_name("PATH")
                .help("A mount point whose volume is gone for good: walk the directory as it is, and end what was below it")
                .long_help(
                    "A directory that a volume was mounted on in the last version and that \
                     nothing is mounted on now is not taken for empty: what was below it is \
                     kept in the version, and the run reports it. Give its path here once the \
                     volume is gone for good: the directory is then walked as it is, and what \
                     was below it and is not there now ends. Can be given more than once.",
                )
                .value_parser(clap::value_parser!(std::path::PathBuf))
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("Where a blob that is too long for memory (over 4 MiB) is kept while it is stored [default: the configuration directory]")
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("wait")
                .long("wait")
                .help("Wait for another command that is changing this backup, instead of failing")
                .action(ArgAction::SetTrue),
        )
}

/// The options that say how a file is compared with what the last run saw
/// of it, to tell whether it has to be read.
fn cache_args() -> [Arg; 3] {
    [
        Arg::new("rehash")
            .long("rehash")
            .help("Read every file, also one whose size, times, inode and device are as the last run saw them")
            .long_help(
                "Read every file for its content, also one whose size, modification and \
                 change times, inode and device are as the last run saw them, which a run \
                 otherwise takes as unchanged without reading it. Use it for a source whose \
                 times cannot be trusted: a filesystem without a change time of its own \
                 (FAT, exFAT), a network filesystem with a clock of its own, a file changed \
                 through a mapping that does not move its times, or after the clock was \
                 set back.",
            )
            .action(ArgAction::SetTrue),
        Arg::new("ignore-inode")
            .long("ignore-inode")
            .help("Take a file as unchanged without comparing its inode number, for a filesystem that makes them up")
            .long_help(
                "Take a file as unchanged without comparing its inode number with what the \
                 last run saw, for a filesystem that makes inode numbers up (some network \
                 and FUSE filesystems give a file another one on each mount). The guarantee \
                 is weaker: a file replaced by another of the same size and times is not \
                 read. A file taken as unchanged so is marked in the stat cache, and the \
                 next run without this option reads it.",
            )
            .action(ArgAction::SetTrue),
        Arg::new("ignore-ctime")
            .long("ignore-ctime")
            .help("Take a file as unchanged without comparing its change time, after a chown -R, say")
            .long_help(
                "Take a file as unchanged without comparing its change time with what the \
                 last run saw: after a `chown -R` or a `chmod -R`, which moves the change \
                 time of every file and would have the run read them all. The guarantee is \
                 weaker: a file changed through a tool that sets its modification time back \
                 is not read. A file taken as unchanged so is marked in the stat cache, and \
                 the next run without this option reads it. Files on FAT and exFAT, which \
                 keep no change time, are always compared so; there, and with this option, \
                 a volume other than the one the last run saw at a mount point has all its \
                 files read, and so has one whose identity cannot be told (any volume on \
                 macOS and FreeBSD).",
            )
            .action(ArgAction::SetTrue),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    fn matches_for(args: &[&str]) -> Result<clap::ArgMatches> {
        Ok(command().try_get_matches_from(args)?)
    }

    #[test]
    fn test_argumets_default() -> Result<()> {
        let matches = matches_for(&["run", "test"])?;
        assert_eq!(
            matches.get_one::<String>("name").map(String::as_str),
            Some("test")
        );
        assert_eq!(matches.get_one::<bool>("gitignore").copied(), Some(false));
        assert_eq!(matches.get_one::<bool>("no-ignore").copied(), Some(false));
        assert_eq!(matches.get_one::<bool>("dry-run").copied(), Some(false));
        assert!(!matches.get_flag("rehash"));
        assert!(!matches.get_flag("ignore-inode"));
        assert!(!matches.get_flag("ignore-ctime"));
        assert!(!matches.get_flag("wait"));
        assert_eq!(matches.get_one::<std::path::PathBuf>("temp-dir"), None);
        Ok(())
    }

    #[test]
    fn test_arguments_temp_dir() -> Result<()> {
        let matches = matches_for(&["run", "test", "--temp-dir", "/mnt/nfs/tmp"])?;
        assert_eq!(
            matches.get_one::<std::path::PathBuf>("temp-dir"),
            Some(&std::path::PathBuf::from("/mnt/nfs/tmp"))
        );
        Ok(())
    }

    #[test]
    fn test_arguments_ignore_inode_and_ctime() -> Result<()> {
        let matches = matches_for(&["run", "test", "--ignore-inode"])?;
        assert!(matches.get_flag("ignore-inode"));
        assert!(!matches.get_flag("ignore-ctime"));
        let matches = matches_for(&["run", "test", "--ignore-ctime", "--ignore-inode"])?;
        assert!(matches.get_flag("ignore-inode"));
        assert!(matches.get_flag("ignore-ctime"));
        Ok(())
    }

    #[test]
    fn test_arguments_wait() -> Result<()> {
        let matches = matches_for(&["run", "test", "--wait"])?;
        assert!(matches.get_flag("wait"));
        Ok(())
    }

    #[test]
    fn test_argumets_gitignore() -> Result<()> {
        let matches = matches_for(&["run", "test", "--gitignore"])?;
        assert_eq!(matches.get_one::<bool>("gitignore").copied(), Some(true));
        assert_eq!(matches.get_one::<bool>("no-ignore").copied(), Some(false));
        Ok(())
    }

    #[test]
    fn test_argumets_no_ignore() -> Result<()> {
        let matches = matches_for(&["run", "test", "--no-ignore"])?;
        assert_eq!(matches.get_one::<bool>("no-ignore").copied(), Some(true));
        Ok(())
    }

    #[test]
    fn test_argumets_dry_run() -> Result<()> {
        let matches = matches_for(&["run", "test", "--dry-run"])?;
        assert_eq!(matches.get_one::<bool>("dry-run").copied(), Some(true));
        Ok(())
    }

    #[test]
    fn test_argumets_gitignore_and_dry_run() -> Result<()> {
        let matches = matches_for(&["run", "test", "--gitignore", "--dry-run"])?;
        assert_eq!(matches.get_one::<bool>("gitignore").copied(), Some(true));
        assert_eq!(matches.get_one::<bool>("dry-run").copied(), Some(true));
        Ok(())
    }

    #[test]
    fn test_arguments_invalid() {
        assert!(command().try_get_matches_from(vec!["run"]).is_err());
    }

    #[test]
    fn test_arguments_invalid_name() {
        for name in ["", "./t", "../t", "t/u", ".t", "_"] {
            assert!(
                command().try_get_matches_from(vec!["run", name]).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn test_arguments_gitignore_conflicts_with_no_ignore() {
        let m = command().try_get_matches_from(vec!["run", "test", "--gitignore", "--no-ignore"]);
        assert!(m.is_err());
    }
}
