use super::validators;
use clap::{Arg, ArgAction, Command};

pub(super) fn command() -> Command {
    Command::new("accept-loss")
        .about("Search for missing data and ask before recording a loss")
        .arg(
            Arg::new("name")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("left-out")
                .long("left-out")
                .value_name("DESTINATION")
                .action(ArgAction::Append)
                .help("Name each detached destination exactly once"),
        )
}
