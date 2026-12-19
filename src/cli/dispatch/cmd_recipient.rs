use crate::cli::actions::Action;
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Action {
    Action::Recipient {
        new: matches.get_flag("new"),
    }
}
