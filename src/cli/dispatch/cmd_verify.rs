use crate::{cli::actions::Action, engine::verify::Depth};
use anyhow::Result;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Verify {
        json: matches.get_flag("json"),
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,
        repair: matches.get_flag("repair"),
        temp_dir: matches.get_one("temp-dir").cloned(),
        depth: matches.get_one("part").copied().map_or_else(
            || {
                if matches.get_flag("deep") {
                    Depth::Bytes
                } else {
                    Depth::Size
                }
            },
            Depth::Part,
        ),
        wait: matches.get_flag("wait"),
        protection: matches.get_flag("protection"),
    })
}
