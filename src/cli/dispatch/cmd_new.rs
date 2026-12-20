use crate::cli::{actions::Action, commands::validators};
use anyhow::Result;
use clap::ArgMatches;
use std::path::PathBuf;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::New {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,

        config: matches
            .get_one::<String>("config")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("Config required"))?,

        directory: Some(
            matches
                .get_many::<PathBuf>("directory")
                .unwrap_or_default()
                .cloned()
                .collect::<Vec<_>>(),
        ),

        file: Some(
            matches
                .get_many::<PathBuf>("file")
                .unwrap_or_default()
                .cloned()
                .collect::<Vec<_>>(),
        ),

        destination: matches
            .get_many::<String>("to")
            .unwrap_or_default()
            .cloned()
            .collect(),

        retention: validators::s3_retention_requests(matches)?,
    })
}
