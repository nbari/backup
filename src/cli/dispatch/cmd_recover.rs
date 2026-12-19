use crate::cli::actions::Action;
use anyhow::{Result, anyhow};
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Recover {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow!("Name required"))?,
        from: matches
            .get_one("from")
            .cloned()
            .ok_or_else(|| anyhow!("A destination is required"))?,
        generation: matches.get_one("generation").copied(),
        at_least: matches.get_one("at-least").copied(),
        reference: matches.get_one("reference").cloned(),
    })
}
