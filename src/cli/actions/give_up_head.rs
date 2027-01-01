use super::{admit_backup_writer, ask_for_mnemonic, lock_backup, terminal};
use crate::{
    cli::globals::GlobalArgs, db::sqlite::SqliteCatalog, engine::prune::give_up_head,
    format1::object_name::HeadName,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::OpenOptions,
    io::{self, IsTerminal},
    sync::Arc,
};

/// # Errors
/// Refuses unattended input, disputed evidence or a changed catalog.
pub async fn handle(
    globals: &GlobalArgs,
    name: &str,
    destination: &str,
    key: HeadName,
    admin: Option<&std::path::Path>,
) -> Result<()> {
    ensure!(!globals.quiet, "Cannot use -q with give-up-head");
    ensure!(
        !cfg!(test) && io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Giving up a catalog needs a terminal for both input and output"
    );
    let lock = Arc::new(lock_backup(globals, name, false).await?);
    admit_backup_writer(globals, name, false, &lock).await?;
    let db = SqliteCatalog::open(&globals.home.join(format!("{name}.db")))?;
    give_up_head::prepare(&db, &lock, destination, key, admin)?;
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("Cannot open the terminal")?;
    terminal::require_foreground(&tty)?;
    let phrase = ask_for_mnemonic(name)?;
    let mut interrupt = terminal::PromptInterrupt::default();
    Box::pin(give_up_head::execute(
        &db,
        lock,
        &phrase,
        destination,
        key,
        &mut io::stdout(),
        || {
            interrupt.ask(
                &mut tty,
                b"Give up this catalog here only. Type its full key: ",
                64,
            )
        },
    ))
    .await
}
