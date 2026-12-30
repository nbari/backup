use super::output::Output;
use crate::{
    cli::globals::GlobalArgs,
    engine::show::{RecordedMounts, entries, named},
    utils::format::{escaped_path, escaped_text},
};
use anyhow::{Result, anyhow};
use std::{io::Write as _, path::PathBuf};

/// Handle the show action.
///
/// # Errors
/// Returns an error if backup databases cannot be listed or read.
pub fn handle(globals: &GlobalArgs, name: Option<&str>) -> Result<()> {
    let mut refusals = Vec::new();
    let (backups, mounts) = if let Some(name) = name {
        let (backup, mounts) = named(&globals.home, name)?;
        (vec![backup], Some(mounts))
    } else {
        let mut backups = Vec::new();
        for entry in entries(&globals.home)? {
            match entry {
                Ok(backup) => backups.push(backup),
                Err(err) => refusals.push(err),
            }
        }
        (backups, None)
    };

    let mut out = Output::stdout();
    if backups.is_empty() && refusals.is_empty() {
        out.line(format_args!("No Backup files found."));
    }

    let mut backup_iter = backups.iter().peekable();

    while let Some(backup) = backup_iter.next() {
        out.line(format_args!("Backup: {}", backup.name));
        if let Some(message) = &backup.note {
            out.line(format_args!("  {message}"));
        }

        if !backup.directories.is_empty() {
            print_tree(
                &mut out,
                "Directories",
                &backup.directories,
                mounts.as_ref(),
                true,
            );
        }

        if !backup.files.is_empty() {
            out.line(format_args!(""));
            print_tree(&mut out, "Files", &backup.files, mounts.as_ref(), false);
        }

        if !backup.destinations.is_empty() {
            out.line(format_args!(""));
            print_targets(&mut out, "Destinations", &backup.destinations, 2);
        }

        if backup.note.is_none() {
            out.line(format_args!(""));
            out.line(format_args!("  Recipients: {}", backup.recipients));
            if let Some(latest) = &backup.latest {
                out.line(format_args!(
                    "  Last completed {} on {}",
                    crate::utils::format::utc(latest.as_of.unwrap_or(latest.completed_at)),
                    latest.system
                ));
                if let Some(label) = &latest.label {
                    out.line(format_args!(
                        "  Label {}",
                        crate::utils::format::escaped_text(label)
                    ));
                }
                if latest.pinned {
                    out.line(format_args!("  Pinned"));
                }
            }
        }
        if mounts.is_some() {
            out.line(format_args!(
                "\n  Mounted means a volume or the recorded directory is there, not that it is the same volume."
            ));
        }

        if backup_iter.peek().is_some() {
            out.line(format_args!(""));
        }
    }

    let result = if refusals.is_empty() {
        Ok(())
    } else {
        let mut stderr = std::io::stderr().lock();
        for err in &refusals {
            let _ = writeln!(stderr, "Error: {}", escaped_text(&format!("{err:#}")));
        }
        Err(anyhow!(
            "Could not read all backup catalogs ({} failed).",
            refusals.len()
        ))
    };
    out.finish(result)
}

fn print_tree(
    out: &mut Output,
    label: &str,
    entries: &[PathBuf],
    mounts: Option<&RecordedMounts>,
    directory: bool,
) {
    out.line(format_args!("  {label}:"));

    let mut iter = entries.iter().peekable();

    while let Some(entry) = iter.next() {
        let is_last = iter.peek().is_none();
        let prefix = if is_last { "└──" } else { "├──" };

        out.line(format_args!("  {prefix} {}", escaped_path(entry)));
        if let Some(mounts) = mounts {
            let branch = if is_last { "   " } else { "│  " };
            let source = mounts.of(entry, directory);
            if let Some(((path, state), farther)) = source.above.split_first() {
                out.line(format_args!(
                    "  {branch} Nearest recorded mount: {} ({state})",
                    escaped_path(path)
                ));
                for (path, state) in farther {
                    out.line(format_args!(
                        "  {branch} Recorded mount above: {} ({state})",
                        escaped_path(path)
                    ));
                }
            } else {
                let on = if directory {
                    "this source"
                } else {
                    "the directory of this file"
                };
                out.line(format_args!(
                    "  {branch} No mount point on record at or above {on}."
                ));
            }
            for (path, state) in source.below {
                out.line(format_args!(
                    "  {branch} Recorded mount below: {} ({state})",
                    escaped_path(path)
                ));
            }
        }
    }
}

fn print_targets(out: &mut Output, label: &str, entries: &[String], indent: usize) {
    out.line(format_args!("{:indent$}{}:", "", label, indent = indent));

    let mut iter = entries.iter().peekable();

    while let Some(entry) = iter.next() {
        let is_last = iter.peek().is_none();
        let prefix = if is_last { "└──" } else { "├──" };

        out.line(format_args!(
            "{:indent$}{} {}",
            "",
            prefix,
            entry,
            indent = indent
        ));
    }
}
