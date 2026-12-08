use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::recover::{Recovered, Recovery},
    storage::DestinationKind,
};
use anyhow::{Result, anyhow};
use std::io::Write;
use zeroize::Zeroizing;

/// Handle the recover action.
///
/// # Errors
/// Returns an error if the backup cannot be recovered: see
/// [`Recovery::begin`] and [`Recovery::recover`].
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let Action::Recover {
        name,
        from,
        generation,
    } = action
    else {
        return Ok(());
    };
    // The name is checked, and held, before the phrase is asked for.
    let recovery = Recovery::begin(&globals.home, &name)?;
    let asked = name.clone();
    let recovered = recovery
        .recover(&from, generation, move || {
            rpassword::prompt_password(format!("Enter the recovery mnemonic for \"{asked}\": "))
                .map(Zeroizing::new)
                .map_err(|err| {
                    anyhow!(
                        "The recovery mnemonic could not be asked for ({err}): recover from a \
                     terminal"
                    )
                })
        })
        .await?;
    if !globals.quiet {
        // Told once the backup is recovered; it is recovered all the same.
        let _ = report(&mut std::io::stdout().lock(), &name, &from, &recovered);
    }
    Ok(())
}

/// What a recovery says once the backup `name` was recovered from `from`.
fn report(
    out: &mut impl Write,
    name: &str,
    from: &str,
    recovered: &Recovered,
) -> std::io::Result<()> {
    writeln!(
        out,
        "Recovered \"{name}\" from {from}: version {} is its latest, as published there \
         (generation {}).",
        recovered.version, recovered.generation
    )?;
    if let Some(moved_from) = &recovered.rebound.moved_from {
        writeln!(
            out,
            "That destination was on record at {moved_from}; it is {from} now."
        )?;
    }
    if let Some((was, detached)) = &recovered.rebound.detached {
        writeln!(
            out,
            "The destination on record at {was} was detached, as {detached}: point it at its \
             disk again with `backup edit {name} --rm-to {detached} --to <path>`."
        )?;
    }
    writeln!(out, "Destinations on record:")?;
    for destination in &recovered.destinations {
        let note = match destination.kind {
            DestinationKind::Detached => " (detached)",
            DestinationKind::S3 => " (not supported yet)",
            DestinationKind::Filesystem => "",
        };
        writeln!(out, "  {}{note}", destination.target)?;
    }
    writeln!(
        out,
        "Stop the scheduled runs of the former host before this backup is run or repaired \
         here: a backup has one writer. Then run `backup verify {name}` (with --deep to read \
         every blob) before relying on the other destinations."
    )?;
    out.flush()
}
