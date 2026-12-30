use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Run {
        json: matches.get_flag("json"),
        strict: matches.get_flag("strict"),
        s3_limits: super::cmd_status::s3_limits(matches)?,
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        gitignore: matches.get_one("gitignore").copied().unwrap_or(false),
        no_ignore: matches.get_one("no-ignore").copied().unwrap_or(false),
        exclude_caches: matches.get_flag("exclude-caches"),
        dry_run: matches.get_one("dry-run").copied().unwrap_or(false),
        metadata_only: matches.get_flag("metadata-only"),
        rehash: matches.get_flag("rehash"),
        label: matches.get_one::<String>("label").cloned(),
        ignore_inode: matches.get_flag("ignore-inode"),
        ignore_ctime: matches.get_flag("ignore-ctime"),
        accept_unmounted: matches
            .get_many::<std::path::PathBuf>("accept-unmounted")
            .map_or_else(Vec::new, |paths| paths.cloned().collect()),
        carry_unmounted: matches.get_flag("carry-unmounted"),
        allow_absent: matches.get_flag("allow-absent"),
        temp_dir: matches.get_one("temp-dir").cloned(),
        wait: matches.get_flag("wait"),
    })
}
