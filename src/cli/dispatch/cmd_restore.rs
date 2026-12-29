use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Restore {
        from: super::cmd_recover::read_from(matches)?,
        temp_dir: matches.get_one("temp-dir").cloned(),
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        target: matches.get_one("target").cloned(),
        literal: matches.get_flag("literal"),
        version: matches.get_one("version").copied(),
        into: matches.get_one("into").cloned(),
        overwrite: matches.get_flag("overwrite"),
        wider_modes: matches.get_flag("wider-modes"),
    })
}
