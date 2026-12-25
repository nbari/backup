use super::validators;
use clap::{Arg, Command};

pub fn command() -> Command {
    Command::new("show")
        .about("Show available backup configurations")
        .arg(
            Arg::new("name")
                .help("Show one backup and check its recorded source mount points")
                .value_parser(validators::is_alphanumeric()),
        )
}
