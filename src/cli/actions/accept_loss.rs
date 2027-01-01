use super::{admit_backup_writer, ask_for_mnemonic, lock_backup, terminal};
use crate::{cli::globals::GlobalArgs, db::sqlite::SqliteCatalog, engine::accept_loss};
use anyhow::{Context, Result, ensure};
use std::{
    fs::OpenOptions,
    io::{self, IsTerminal},
    sync::Arc,
};

/// # Errors
/// Stops on failed checks, declined consent or incomplete publication.
pub async fn handle(globals: &GlobalArgs, name: &str, left_out: &[String]) -> Result<()> {
    ensure!(!globals.quiet, "Cannot use -q with accept-loss");
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Accepting a loss needs a terminal for both input and output"
    );
    let lock = Arc::new(lock_backup(globals, name, false).await?);
    admit_backup_writer(globals, name, false, &lock).await?;
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("Cannot open the terminal for confirmation")?;
    terminal::require_foreground(&tty)?;
    let catalog = SqliteCatalog::open(&globals.home.join(format!("{name}.db")))?;
    let words = ask_for_mnemonic(name)?;
    let mut interrupt = terminal::PromptInterrupt::default();
    let confirm = |count: u64| {
        let question =
            format!("{count} files. These files may not restore. Type the number of files: ");
        let line = interrupt.ask(&mut tty, question.as_bytes(), 32)?;
        Ok(line == format!("{count}\n"))
    };
    Box::pin(accept_loss::execute(
        &catalog,
        lock,
        &words,
        left_out,
        &mut io::stdout(),
        confirm,
    ))
    .await
}
