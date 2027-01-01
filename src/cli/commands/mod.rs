mod cmd_accept_loss;
pub mod cmd_edit;
pub mod cmd_export;
mod cmd_give_up_head;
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
pub mod validators;

use clap::{
    Arg, ColorChoice, Command,
    builder::styling::{AnsiColor, Effects, Styles},
};
use std::{env, path::PathBuf};

fn version_label() -> Arg {
    Arg::new("version-label")
        .long("version-label")
        .value_name("TEXT")
        .help("Select a version by exact label, even if the label is all digits")
        .conflicts_with("version")
}

pub fn new(config_path: PathBuf) -> Command {
    let styles = Styles::styled()
        .header(AnsiColor::Yellow.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Blue.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Green.on_default());

    Command::new("backup")
        .about("Create compressed and encrypted backups")
        .after_help("Note: To exclude specific files or directories from backups, create a `.backupignore` file in the backup directory and list the patterns to exclude.")
        .arg_required_else_help(true)
        .version(env!("CARGO_PKG_VERSION"))
        .long_version(env!("BACKUP_LONG_VERSION"))
        .color(ColorChoice::Auto)
        .styles(styles)
        .arg(
            Arg::new("config")
                .short('c')
                .long("config")
                .help("Path to the configuration files")
                .default_value(config_path.into_os_string())
                .global(true),
        )
        .arg(
            Arg::new("quiet")
                .short('q')
                .long("quiet")
                .help("Suppress progress and summary output")
                .global(true)
                .action(clap::ArgAction::SetTrue),
        )
        .subcommand(cmd_accept_loss::command())
        .subcommand(cmd_give_up_head::command())
        .subcommand(cmd_edit::command())
        .subcommand(cmd_export::command())
        .subcommand(cmd_new::command())
        .subcommand(cmd_prune::command())
        .subcommand(cmd_recipient::command())
        .subcommand(cmd_restore::command())
        .subcommand(cmd_recover::command())
        .subcommand(cmd_run::command())
        .subcommand(cmd_show::command())
        .subcommand(cmd_status::command())
        .subcommand(cmd_unseal::command())
        .subcommand(cmd_verify::command())
        .subcommand(cmd_view::command())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};
    use std::path::PathBuf;

    #[tokio::test]
    async fn version_labels_select_only_completed_versions() -> Result<()> {
        use crate::cli::{actions, dispatch, globals::GlobalArgs};
        let dir = crate::engine::testing::temp_config()?;
        let cfg = dir.path();
        let path = cfg.join("t.db");
        crate::db::sqlite::SqliteCatalog::initialize(&path)?;
        let db = rusqlite::Connection::open(path)?;
        crate::db::sqlite::save_backup_id_in(
            &db,
            &crate::format1::sign::BackupId::parse(&[7; 32])?,
        )?;
        for id in 1..=21 {
            db.execute(
                "INSERT INTO Versions (version_id,system,scanned_at,completed_at,created_gen,needs_gen,label)
                 VALUES (?1,'linux',1,1,1,1,printf('kept-%02d',?1))", [id])?;
        }
        db.execute_batch("UPDATE Versions SET label='1' WHERE version_id=21;
            INSERT INTO Versions(system,created_gen,needs_gen,label) VALUES('linux',1,1,'unfinished');")?;
        let globals = GlobalArgs::new(cfg, true);
        for command in ["view", "restore"] {
            let mut args = vec!["backup", command, "t"];
            if command == "restore" {
                args.extend(["--into", "unused"]);
            }
            args.extend(["--version-label", "1"]);
            let matches = new(cfg.into()).try_get_matches_from(&args)?;
            let selected = match dispatch::handler(&matches)? {
                actions::Action::View { version, .. } => {
                    crate::engine::view::load_snapshot(cfg, "t", version, None)?
                        .context("no snapshot")?
                        .version
                }
                actions::Action::Restore { version, .. } => crate::engine::restore::select_as(
                    cfg,
                    "t",
                    None,
                    version,
                    crate::engine::view::Reading::AsListed,
                )?
                .context("no selection")?
                .version(),
                _ => anyhow::bail!("unexpected action"),
            };
            assert_eq!(selected, 21);
            args.pop();
            args.push("missing");
            let matches = new(cfg.into()).try_get_matches_from(&args)?;
            let action = dispatch::handler(&matches)?;
            let result = if command == "restore" {
                actions::restore::handle(action, &globals).await
            } else {
                actions::view::handle(action, &globals).await
            };
            let error = result.err().context("accepted missing label")?.to_string();
            assert!(
                error.contains("missing") && error.contains("kept-20"),
                "{error}"
            );
            assert_eq!(error.matches("kept-").count(), 19, "{error}");
            assert!(
                !error.contains("unfinished") && !error.contains("kept-01"),
                "{error}"
            );
            args.extend(["--version", "1"]);
            assert!(new(cfg.into()).try_get_matches_from(args).is_err());
        }
        Ok(())
    }

    #[test]
    fn test_new() -> Result<()> {
        let command = new(PathBuf::from("."));

        assert_eq!(command.get_name(), "backup");
        assert_eq!(
            command.get_about().context("missing about")?.to_string(),
            "Create compressed and encrypted backups"
        );
        assert_eq!(
            command
                .get_version()
                .context("missing version")?
                .to_string(),
            env!("CARGO_PKG_VERSION")
        );

        Ok(())
    }

    /// `docs/commands.md` has a section for each command, whose table names
    /// exactly the options the command takes, with their short forms.
    #[test]
    fn the_reference_lists_every_option() -> Result<()> {
        let page = include_str!("../../../docs/commands.md");
        let rows = |heading: &str| -> Result<Vec<String>> {
            let mut lines = page.lines().skip_while(|line| *line != heading);
            lines
                .next()
                .with_context(|| format!("no section {heading:?}"))?;
            let mut options: Vec<String> = lines
                .take_while(|line| !line.starts_with("## "))
                .filter(|line| line.starts_with("| `-"))
                .map(|line| {
                    line.split('|')
                        .nth(1)
                        .unwrap_or_default()
                        .split([' ', '`', ','])
                        .filter(|word| word.starts_with('-'))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect();
            options.sort();
            Ok(options)
        };
        let options = |command: &Command| -> Vec<String> {
            let mut options: Vec<String> =
                command
                    .get_arguments()
                    .filter(|arg| !arg.is_hide_set())
                    .filter_map(|arg| {
                        let long = arg.get_long()?;
                        Some(arg.get_short().map_or_else(
                            || format!("--{long}"),
                            |short| format!("-{short} --{long}"),
                        ))
                    })
                    .collect();
            options.sort();
            options
        };

        let command = new(PathBuf::from("."));
        let mut global = options(&command);
        global.push("-h --help".to_string());
        global.sort();
        assert_eq!(rows("## Options of every command")?, global);

        let mut sections: Vec<String> = Vec::new();
        for sub in command.get_subcommands() {
            let heading = format!("## backup {}", sub.get_name());
            assert_eq!(rows(&heading)?, options(sub), "{heading}");
            sections.push(heading);
        }
        sections.sort();
        let mut documented: Vec<&str> = page
            .lines()
            .filter(|line| line.starts_with("## backup "))
            .collect();
        documented.sort_unstable();
        assert_eq!(documented, sections);

        Ok(())
    }

    #[test]
    fn test_version_flags() -> Result<()> {
        for (flag, expected) in [
            ("-V", env!("CARGO_PKG_VERSION")),
            ("--version", env!("BACKUP_LONG_VERSION")),
        ] {
            let output = new(PathBuf::from("."))
                .try_get_matches_from(["backup", flag])
                .err()
                .context("version flag should exit after printing")?;
            assert_eq!(output.kind(), clap::error::ErrorKind::DisplayVersion);
            assert_eq!(output.to_string(), format!("backup {expected}\n"));
        }
        Ok(())
    }

    #[test]
    fn test_quiet_flag() -> Result<()> {
        let matches = new(PathBuf::from(".")).try_get_matches_from(vec!["backup", "-q", "show"])?;

        assert!(matches.get_flag("quiet"));
        Ok(())
    }
}
