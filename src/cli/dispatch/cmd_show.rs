use crate::cli::actions::Action;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Action {
    Action::Show {
        name: matches.get_one("name").cloned(),
    }
}
