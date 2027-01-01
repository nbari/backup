pub mod cmd_edit;
pub mod cmd_export;
pub mod cmd_new;
pub mod cmd_prune;
pub mod cmd_recipient;
pub mod cmd_recover;
pub mod cmd_restore;
pub mod cmd_run;
pub mod cmd_show;
pub mod cmd_status;
pub mod cmd_unseal;
pub mod cmd_verify;
pub mod cmd_view;

use crate::cli::actions::Action;
use anyhow::{Context, Result, anyhow};

fn version(matches: &clap::ArgMatches) -> crate::db::sqlite::history::VersionRequest {
    use crate::db::sqlite::history::VersionRequest;
    match matches.get_one::<String>("version-label") {
        Some(label) => VersionRequest::Label(label.clone()),
        None => matches.get_one::<i64>("version").copied().into(),
    }
}

/// Helper function to get subcommand matches
pub fn get_subcommand_matches<'a>(
    matches: &'a clap::ArgMatches,
    subcommand: &str,
) -> Result<&'a clap::ArgMatches> {
    matches
        .subcommand_matches(subcommand)
        .context("arguments not found")
}

pub fn handler(matches: &clap::ArgMatches) -> Result<Action> {
    match matches.subcommand_name() {
        Some("give-up-head") => {
            let args = get_subcommand_matches(matches, "give-up-head")?;
            Ok(Action::GiveUpHead {
                s3_admin_config: args.get_one("s3-admin-config").cloned(),
                name: args
                    .get_one::<String>("name")
                    .context("Missing backup name")?
                    .clone(),
                destination: args
                    .get_one::<String>("destination")
                    .context("Missing destination")?
                    .clone(),
                key: *args.get_one("key").context("Missing head key")?,
            })
        }
        Some("accept-loss") => {
            let args = get_subcommand_matches(matches, "accept-loss")?;
            Ok(Action::AcceptLoss {
                name: args
                    .get_one::<String>("name")
                    .context("Missing backup name")?
                    .clone(),
                left_out: args
                    .get_many::<String>("left-out")
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect(),
            })
        }
        Some("new") => cmd_new::dispatch(get_subcommand_matches(matches, "new")?),
        Some("show") => Ok(cmd_show::dispatch(get_subcommand_matches(matches, "show")?)),
        Some("status") => cmd_status::dispatch(get_subcommand_matches(matches, "status")?),
        Some("run") => cmd_run::dispatch(get_subcommand_matches(matches, "run")?),
        Some("prune") => cmd_prune::dispatch(get_subcommand_matches(matches, "prune")?),
        Some("view") => cmd_view::dispatch(get_subcommand_matches(matches, "view")?),
        Some("edit") => cmd_edit::dispatch(get_subcommand_matches(matches, "edit")?),
        Some("export") => cmd_export::dispatch(get_subcommand_matches(matches, "export")?),
        Some("restore") => cmd_restore::dispatch(get_subcommand_matches(matches, "restore")?),
        Some("unseal") => cmd_unseal::dispatch(get_subcommand_matches(matches, "unseal")?),
        Some("verify") => cmd_verify::dispatch(get_subcommand_matches(matches, "verify")?),
        Some("recover") => cmd_recover::dispatch(get_subcommand_matches(matches, "recover")?),
        Some("recipient") => Ok(cmd_recipient::dispatch(get_subcommand_matches(
            matches,
            "recipient",
        )?)),

        _ => Err(anyhow!("Unsupported command")),
    }
}
