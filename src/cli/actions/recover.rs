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
        let _ = report(&mut std::io::stdout().lock(), &name, &recovered);
    }
    Ok(())
}

/// What a recovery says once the backup `name` was recovered.
fn report(out: &mut impl Write, name: &str, recovered: &Recovered) -> std::io::Result<()> {
    let (at, version) = (&recovered.at, recovered.version);
    writeln!(
        out,
        "Recovered \"{name}\" from {at}: version {version} is its latest, as published there \
         (generation {}).",
        recovered.generation
    )?;
    match recovered.rebound.held {
        Some(held) if held == version => {
            writeln!(out, "{at} holds every blob of version {version}.")?;
        }
        Some(held) => writeln!(
            out,
            "{at} holds every blob of version {held}, not of version {version}: what it lacks \
             is restored from the other destinations, if they have it."
        )?,
        None => writeln!(
            out,
            "{at} holds no version whole: what it lacks is restored from the other \
             destinations, if they have it."
        )?,
    }
    if let Some(newer) = recovered.newer {
        writeln!(
            out,
            "{at} holds generation {newer} of the catalog, newer than the one recovered: runs \
             and repairs of this catalog write nothing there (restores read from it)."
        )?;
    }
    if let Some(moved_from) = &recovered.rebound.moved_from {
        writeln!(
            out,
            "That destination was on record at {moved_from}; it is {at} now."
        )?;
    }
    for (was, detached) in &recovered.rebound.detached {
        let add = if DestinationKind::detached_layout(detached) == Some(DestinationKind::S3) {
            "add it where it is (`backup edit {name} --to <s3-target>`)"
        } else {
            "add its disk where it is (`backup edit {name} --to <path>`)"
        }
        .replace("{name}", name);
        writeln!(
            out,
            "The destination on record at {was} is detached ({detached}): {add} and it is that \
             destination again, with its records."
        )?;
    }
    for removed in &recovered.rebound.removed {
        writeln!(
            out,
            "{removed} was on record where {at} is, and was never enrolled: it is removed."
        )?;
    }
    for unread in &recovered.unread {
        writeln!(
            out,
            "{unread} could not be looked at, to tell whether it is {at} under another name: it \
             stays as it is. If it is, remove it (`backup edit {name} --rm-id <number>`)."
        )?;
    }
    writeln!(out, "Destinations on record:")?;
    for destination in &recovered.destinations {
        let note = match destination.kind {
            DestinationKind::Detached => " (detached)",
            DestinationKind::S3 | DestinationKind::Filesystem => "",
        };
        writeln!(out, "  {}{note}", destination.label())?;
    }
    writeln!(
        out,
        "Stop the scheduled runs of the former host before this backup is run or repaired \
         here: a backup has one writer. Then run `backup verify {name}` (with --deep to read \
         every blob) before relying on the other destinations."
    )?;
    out.flush()
}
