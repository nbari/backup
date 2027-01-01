use super::output::Output;
use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::status,
    utils::format::{escaped_path, escaped_text},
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
        losses,
        max_age,
        max_read_age,
        allow_behind,
        s3_limits,
    } = action
    else {
        return Err(anyhow!("Expected a status action"));
    };
    let mut count = 0_u64;
    let mut write_loss = |version: i64, path: &std::path::Path, later: bool| -> Result<()> {
        let path = escaped_path(path);
        if json {
            output.write_all(if count == 0 { b"{\"losses\":[" } else { b"," })?;
            let row = if later {
                serde_json::json!({ "version": version, "path": path, "after_acceptance": true })
            } else {
                serde_json::json!({ "version": version, "path": path })
            };
            serde_json::to_writer(&mut output, &row)?;
        } else {
            let note = if later {
                " (affected after the acceptance)"
            } else {
                ""
            };
            writeln!(output, "Given up in version {version}: {path}{note}")?;
        }
        count += 1;
        Ok(())
    };
    let mut report = status::status_with_losses(
        &globals.home,
        &name,
        now,
        max_age,
        allow_behind,
        &s3_limits,
        (losses && (json || !globals.quiet)).then_some(&mut write_loss),
    )?;
    if let Some(limit) = max_read_age {
        report.check_read_age(now, limit);
    }
    for warning in &report.size_limit_warnings {
        let _ = writeln!(io::stderr(), "Warning: {warning}");
    }
    for notice in &report.given_up_heads {
        let _ = writeln!(io::stderr(), "{notice}");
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
        let body = report.json()?;
        if losses {
            // The array is written before the disk checks. Append the usual
            // fields to the same object without buffering the paths.
            if count == 0 {
                output.write_all(b"{\"losses\":[")?;
            }
            let fields = body
                .strip_prefix('{')
                .ok_or_else(|| anyhow!("Expected a status object"))?;
            writeln!(output, "],\"loss_count\":{count},{fields}")?;
        } else {
            writeln!(output, "{body}")?;
        }
    } else if !globals.quiet {
        if losses {
            writeln!(output, "Paths given up across kept versions: {count}\n")?;
        }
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
