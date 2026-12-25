use anyhow::Result;
use backup::cli::{actions, actions::Action, exit, start};
use std::{io::Write, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // The status is what a scheduler acts on: it stands even when the
            // message cannot be written.
            let _ = writeln!(std::io::stderr(), "Error: {err:?}");
            ExitCode::from(exit::status(&err))
        }
    }
}

async fn run() -> Result<()> {
    // Start the program
    let (action, globals) = start()?;

    // Handle the action
    match action {
        Action::New { .. } => actions::new::handle(action, &globals)?,
        Action::Show { name } => actions::show::handle(&globals, name.as_deref())?,
        Action::Status { .. } => actions::status::handle(action, &globals)?,
        Action::Prune { .. } => actions::prune::handle(action, &globals).await?,
        Action::Run { .. } => actions::run::handle(action, globals).await?,
        Action::View { .. } => actions::view::handle(action, &globals)?,
        Action::Edit { .. } => actions::edit::handle(action, &globals)?,
        Action::Export { .. } => actions::export::handle(action, &globals)?,
        Action::Restore { .. } => actions::restore::handle(action, &globals).await?,
        Action::Unseal { .. } => actions::unseal::handle(action, &globals)?,
        Action::Verify { .. } => actions::verify::handle(action, &globals).await?,
        Action::Recover { .. } => actions::recover::handle(action, &globals).await?,
        Action::Recipient { .. } => actions::recipient::handle(&action, &globals)?,
    }

    Ok(())
}
