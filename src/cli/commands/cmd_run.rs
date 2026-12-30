use super::validators;
use clap::{Arg, ArgAction, Command};

/// The long help of `--allow-absent`: what absent is, what it cannot tell,
/// and what a run and a repair give a disk that comes back.
const ALLOW_ABSENT_HELP: &str = "A disk destination that is away is reported as absent instead of failed, \
     with the newest version sealed there and its age (`status \
     --allow-behind` turns red when it stays away past its duration). It is \
     absent only when nothing is at its path, or when its path is a directory \
     with nothing mounted on it and no directory of the backup in it (an empty \
     mount point). A file or a link that leads nowhere at the path, a file or \
     a link in place of the backup's directory, and a volume mounted there \
     without it (a blank or another disk) fail the run. A destination that is \
     a plain directory on its parent's filesystem whose backup directory was \
     removed looks like an empty mount point: use the flag for destinations \
     that are mount points of their own. Where the system does not tell \
     whether something is mounted there, the destination fails.\n\n\
     The run exits with status 0 when one destination at least holds and \
     seals the version and no other one failed; when none seals it (every \
     disk away, for example), the version is recorded and the run fails. With no attached \
     destination, the run fails before recording a version. Everything else still fails the run: a disk with another \
     marker, a catalog head rolled back or newer than this catalog, a head or \
     marker that cannot be read, a write error, and any refusal or error of \
     an S3 destination. A run that admits no destination and finds a newer \
     catalog at one still stops before its scan and records nothing.\n\n\
     The next run that finds the disk stores there what its version needs \
     and seals there the earlier versions whose chunks it already holds. \
     `backup verify NAME --repair` fills the others only where their content \
     can still be read: from a destination attached during the repair, or \
     from the source where a file still has those bytes. What a version first \
     stored while one disk was away reaches the other disk from that disk \
     (both attached) or from the source; what was new in a version recorded \
     with every disk away and is no longer in the source can be read from \
     nowhere, and that version stays incomplete. Before a disk leaves, run a repair with \
     both attached that exits with status 0.";

pub fn command() -> Command {
    Command::new("run")
        .about("Run backup")
        .long_about(
            "Run backup\n\n\
             Only one command changes a backup at a time. If another run, repair or \
             edit is still at work, this run changes nothing and exits with status \
             75, so a scheduled run that overlaps the previous one can be told from \
             a failed run (status 1). Use --wait to wait for the other one instead.\n\n\
             A run needs a destination. With none attached, --metadata-only can record \
             a version whose data is already stored or empty. With a destination, \
             run without --metadata-only. --dry-run works without a destination.\n\n\
             A destination that cannot be supplied fails the run (status 1). Other \
             destinations can still be supplied. Recording a version requires a stored \
             copy of every new chunk. With \
             --allow-absent, a disk destination with nothing at its path, or whose \
             directory is an empty mount point (nothing mounted on it, no directory of \
             the backup in it), is reported as absent with the newest version sealed \
             there and its age, and is no failure as long as one destination at least \
             holds and seals the version and no other one failed.",
        )
        .arg(
            Arg::new("json")
                .long("json")
                .help("Print one JSON report to stdout")
                .conflicts_with("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .value_parser(validators::is_alphanumeric())
                .required(true),
        )
        .args(reporting_args())
        .args(ignore_args())
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .help("Do not create the backup, only show what would be done")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("metadata-only")
                .long("metadata-only")
                .help("Record metadata for already stored or empty data with no attached destination")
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
            Arg::new("carry-unmounted")
                .long("carry-unmounted")
                .help("Allow sources that yield no files because of missing mounts after recovery")
                .long_help(
                    "Until a version is recorded after recovery, a run refuses a configured \
                     source with a missing recorded mount at or above it (for a file, at or \
                     above the directory it is in). It also refuses a source directory with a \
                     missing mount below it if its walk finds no file to scan. If that walk finds a file, the run only warns. A dry run reports \
                     what would refuse a live run. Use this option to carry the old content \
                     on purpose.",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allow-absent")
                .long("allow-absent")
                .help("A disk destination that is not mounted is absent, not a failure, while another destination seals the version (rotated disks)")
                .long_help(ALLOW_ABSENT_HELP)
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("Where the pack plan and packs over 4 MiB are kept [default: the configuration directory]")
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("wait")
                .long("wait")
                .help("Wait for another command that is changing this backup, instead of failing")
                .action(ArgAction::SetTrue),
        )
}

fn reporting_args() -> [Arg; 3] {
    [
        Arg::new("label").long("label").value_name("TEXT")
            .help("Give the new version a unique label").conflicts_with("dry-run"),
        Arg::new("strict")
            .long("strict")
            .help("Exit 3 if the completed run had unreadable paths or torn files")
            .long_help("Exit 3 if the completed run had unreadable paths or torn files. A named file (-f) confirmed missing counts as deleted and leaves an otherwise successful run at exit 0.")
            .conflicts_with("dry-run")
            .action(ArgAction::SetTrue),
        super::validators::s3_limit().conflicts_with("dry-run"),
    ]
}

fn ignore_args() -> [Arg; 3] {
    [
        Arg::new("gitignore")
            .long("gitignore")
            .help("Also apply .gitignore rules while scanning")
            .conflicts_with("no-ignore")
            .action(ArgAction::SetTrue),
        Arg::new("no-ignore")
            .long("no-ignore")
            .help("Do not apply .backupignore or .gitignore rules")
            .conflicts_with("gitignore")
            .action(ArgAction::SetTrue),
        Arg::new("exclude-caches")
            .long("exclude-caches")
            .help("Exclude the contents of directories marked by CACHEDIR.TAG")
            .long_help(
                "Exclude the contents of directories with a valid CACHEDIR.TAG, keeping each \
                 directory and its tag even if an ignore rule matches the tag. Also applies at \
                 mounted directories and source roots. Separately named files and nested \
                 source directories are still scanned. Tags above a source directory are \
                 ignored. Works with either --gitignore or --no-ignore.",
            )
            .action(ArgAction::SetTrue),
    ]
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
        assert!(!matches.get_flag("allow-absent"));
        assert_eq!(matches.get_one::<std::path::PathBuf>("temp-dir"), None);
        Ok(())
    }

    #[test]
    fn test_arguments_allow_absent() -> Result<()> {
        let matches = matches_for(&["run", "test", "--allow-absent"])?;
        assert!(matches.get_flag("allow-absent"));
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
