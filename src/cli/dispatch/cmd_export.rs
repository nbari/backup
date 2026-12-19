use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;
use std::path::PathBuf;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Export {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        file: matches
            .get_one::<PathBuf>("file")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("A file to write is required"))?,
        version: matches.get_one("version").copied(),
        plain: matches.get_flag("plain"),
        key_file: matches.get_one("key-file").cloned(),
        temp_dir: matches.get_one("temp-dir").cloned(),
    })
}
