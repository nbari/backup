use crate::format1::object_name::HeadName;
use clap::{Arg, Command};

pub(super) fn command() -> Command {
    Command::new("give-up-head")
        .about("Let prune stop protecting one old catalog at one destination")
        .arg(
            Arg::new("name")
                .required(true)
                .value_parser(super::validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("destination")
                .long("destination")
                .required(true)
                .value_name("DESTINATION"),
        )
        .arg(
            Arg::new("s3-admin-config")
                .long("s3-admin-config")
                .value_name("FILE")
                .help("Private S3 config for version reads and any extra publication")
                .value_parser(clap::value_parser!(std::path::PathBuf)),
        )
        .arg(
            Arg::new("key")
                .long("key")
                .required(true)
                .value_name("HEAD_KEY")
                .value_parser(|s: &str| HeadName::parse(s).map_err(|_| "Type the full heads/ key")),
        )
}
