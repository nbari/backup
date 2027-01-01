use anyhow::Result;
use backup::cli::{actions, actions::Action, exit, globals::GlobalArgs, start};
use std::{io::Write, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    match Box::pin(run()).await {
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

    if matches!(
        action,
        Action::View { from: Some(_), .. }
            | Action::Restore { from: Some(_), .. }
            | Action::Restore { into: None, .. }
    ) {
        let streaming = matches!(action, Action::Restore { into: None, .. });
        // Install the listener before the command can issue a confirmation
        // prompt or hand verified bytes to the stdout writer thread.
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        return tokio::select! {
            biased;
            _ = interrupt.recv() => {
                if streaming {
                    Err(anyhow::anyhow!("Interrupted. Standard output is incomplete."))
                } else {
                    Err(anyhow::anyhow!("Interrupted"))
                }
            }
            result = Box::pin(execute(action, globals)) => result,
        };
    }
    Box::pin(execute(action, globals)).await
}

async fn execute(action: Action, globals: GlobalArgs) -> Result<()> {
    // Handle the action
    match action {
        Action::GiveUpHead {
            s3_admin_config,
            name,
            destination,
            key,
        } => {
            actions::give_up_head::handle(
                &globals,
                &name,
                &destination,
                key,
                s3_admin_config.as_deref(),
            )
            .await?;
        }
        Action::AcceptLoss { name, left_out } => {
            actions::accept_loss::handle(&globals, &name, &left_out).await?;
        }
        Action::New { .. } => actions::new::handle(action, &globals)?,
        Action::Show { name } => actions::show::handle(&globals, name.as_deref())?,
        Action::Status { .. } => actions::status::handle(action, &globals)?,
        Action::Prune { .. } => actions::prune::handle(action, &globals).await?,
        Action::Run { .. } => actions::run::handle(action, globals).await?,
        Action::View { .. } => actions::view::handle(action, &globals).await?,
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
