use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::status,
    utils::format::escaped_text,
};
use anyhow::{Result, anyhow};
use std::io::{self, Write};

/// Handle the status action.
///
/// # Errors
/// Returns an error if the backup is missing or its catalog cannot be read,
/// and, after the report, when the backup is not ok: the exit status tells a
/// scheduler what the report says.
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let now = jiff::Timestamp::now().as_second();
    handle_to(action, globals, now, io::stdout().lock())
}

/// Report the status of the backup at `now` (Unix seconds) to `output`.
///
/// With `--json` the object is written whatever `-q` says: it is the output
/// asked for. Without it, `-q` leaves the text out, and a backup that is not
/// ok still fails, with the reasons in the error.
pub(crate) fn handle_to(
    action: Action,
    globals: &GlobalArgs,
    now: i64,
    mut output: impl Write,
) -> Result<()> {
    let Action::Status {
        name,
        json,
        max_age,
        allow_behind,
    } = action
    else {
        return Err(anyhow!("Expected a status action"));
    };
    let report = status::status(&globals.home, &name, now, max_age, allow_behind)?;
    if json {
        writeln!(output, "{}", report.json()?)?;
    } else if !globals.quiet {
        report.write_text(&mut output)?;
    }
    output.flush()?;
    if report.ok() {
        Ok(())
    } else {
        Err(anyhow!(
            "Backup \"{name}\" is not ok: {}",
            escaped_text(&report.reasons.join("; "))
        ))
    }
}
