use crate::cli::actions::Action;
use anyhow::Result;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Verify {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        repair: matches.get_flag("repair"),
        temp_dir: matches.get_one("temp-dir").cloned(),
        deep: matches.get_flag("deep"),
        wait: matches.get_flag("wait"),
        protection: matches.get_flag("protection"),
    })
}
