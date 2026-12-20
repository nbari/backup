use crate::cli::{actions::Action, commands::validators};
use anyhow::Result;
use clap::ArgMatches;
use std::path::PathBuf;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Edit {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,

        add_directories: matches
            .get_many::<PathBuf>("directory")
            .unwrap_or_default()
            .cloned()
            .collect(),

        add_files: matches
            .get_many::<PathBuf>("file")
            .unwrap_or_default()
            .cloned()
            .collect(),

        add_destinations: matches
            .get_many::<String>("to")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_directories: matches
            .get_many::<PathBuf>("rm-dir")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_files: matches
            .get_many::<PathBuf>("rm-file")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_destinations: matches
            .get_many::<String>("rm-to")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_destination_ids: matches
            .get_many::<i64>("rm-id")
            .unwrap_or_default()
            .copied()
            .collect(),

        retention: validators::s3_retention_requests(matches)?
            .into_iter()
            .map(|(target, wanted)| (target, Some(wanted)))
            .chain(
                matches
                    .get_many::<String>("clear-s3-retention")
                    .unwrap_or_default()
                    .map(|target| (target.clone(), None)),
            )
            .collect(),

        add_recipient: matches.get_one::<String>("add-recipient").cloned(),
        remove_recipient: matches.get_one::<String>("rm-recipient").cloned(),
    })
}
