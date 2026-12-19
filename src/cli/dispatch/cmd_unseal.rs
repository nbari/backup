use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;
use std::path::PathBuf;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Unseal {
        sealed: matches
            .get_one::<PathBuf>("sealed")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("A sealed export to read is required"))?,
        file: matches
            .get_one::<PathBuf>("file")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("A file to write is required"))?,
        key_file: matches.get_one("key-file").cloned(),
    })
}
