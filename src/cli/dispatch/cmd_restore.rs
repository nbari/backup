use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;
use std::path::PathBuf;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Restore {
        temp_dir: matches.get_one("temp-dir").cloned(),
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        target: matches.get_one("target").cloned(),
        literal: matches.get_flag("literal"),
        version: matches.get_one("version").copied(),
        into: matches
            .get_one::<PathBuf>("into")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("A directory to restore into is required"))?,
        overwrite: matches.get_flag("overwrite"),
        wider_modes: matches.get_flag("wider-modes"),
    })
}
