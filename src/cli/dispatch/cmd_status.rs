use crate::cli::{
    actions::Action,
    commands::cmd_status::{allow_behind, max_age},
};
use anyhow::{Context, Result};
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Status {
        name: matches
            .get_one::<String>("name")
            .cloned()
            .context("Name required")?,
        json: matches.get_flag("json"),
        max_age: max_age(matches),
        allow_behind: allow_behind(matches),
    })
}
