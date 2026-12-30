use super::output::Output;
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
    let mut out = Output::stdout();
    let result = handle_to(action, globals, now, &mut out);
    out.finish(result)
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
        s3_limits,
    } = action
    else {
        return Err(anyhow!("Expected a status action"));
    };
    let report =
        status::status_with_limits(&globals.home, &name, now, max_age, allow_behind, &s3_limits)?;
    for warning in &report.size_limit_warnings {
        let _ = writeln!(io::stderr(), "Warning: {warning}");
    }
    for site in &report.catalog.destinations {
        if let Some(warning) = report
            .capacity
            .get(&site.dest_id)
            .and_then(|capacity| capacity.warning(&name, &site.label(), site.kind))
        {
            let _ = writeln!(io::stderr(), "{warning}");
        }
    }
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
