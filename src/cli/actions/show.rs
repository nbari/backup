use crate::{
    cli::globals::GlobalArgs,
    engine::show::{RecordedMounts, list, named},
    utils::format::escaped_path,
};
use anyhow::Result;
use std::path::PathBuf;

/// Handle the show action.
///
/// # Errors
/// Returns an error if backup databases cannot be listed or read.
pub fn handle(globals: &GlobalArgs, name: Option<&str>) -> Result<()> {
    let (backups, mounts) = if let Some(name) = name {
        let (backup, mounts) = named(&globals.home, name)?;
        (vec![backup], Some(mounts))
    } else {
        (list(&globals.home)?, None)
    };

    if backups.is_empty() {
        println!("No Backup files found.");
        return Ok(());
    }

    let mut backup_iter = backups.iter().peekable();

    while let Some(backup) = backup_iter.next() {
        println!("Backup: {}", backup.name);
        if let Some(message) = &backup.note {
            println!("  {message}");
        }

        if !backup.directories.is_empty() {
            print_tree("Directories", &backup.directories, mounts.as_ref(), true);
        }

        if !backup.files.is_empty() {
            println!();
            print_tree("Files", &backup.files, mounts.as_ref(), false);
        }

        if !backup.destinations.is_empty() {
            println!();
            print_targets("Destinations", &backup.destinations, 2);
        }

        if backup.note.is_none() {
            println!();
            println!("  Recipients: {}", backup.recipients);
        }
        if mounts.is_some() {
            println!(
                "\n  Mounted means a volume or the recorded directory is there, not that it is the same volume."
            );
        }

        if backup_iter.peek().is_some() {
            println!();
        }
    }

    Ok(())
}

fn print_tree(label: &str, entries: &[PathBuf], mounts: Option<&RecordedMounts>, directory: bool) {
    println!("  {label}:");

    let mut iter = entries.iter().peekable();

    while let Some(entry) = iter.next() {
        let is_last = iter.peek().is_none();
        let prefix = if is_last { "└──" } else { "├──" };

        println!("  {prefix} {}", escaped_path(entry));
        if let Some(mounts) = mounts {
            let branch = if is_last { "   " } else { "│  " };
            let source = mounts.of(entry, directory);
            if let Some(((path, state), farther)) = source.above.split_first() {
                println!(
                    "  {branch} Nearest recorded mount: {} ({state})",
                    escaped_path(path)
                );
                for (path, state) in farther {
                    println!(
                        "  {branch} Recorded mount above: {} ({state})",
                        escaped_path(path)
                    );
                }
            } else {
                let on = if directory {
                    "this source"
                } else {
                    "the directory of this file"
                };
                println!("  {branch} No mount point on record at or above {on}.");
            }
            for (path, state) in source.below {
                println!(
                    "  {branch} Recorded mount below: {} ({state})",
                    escaped_path(path)
                );
            }
        }
    }
}

fn print_targets(label: &str, entries: &[String], indent: usize) {
    println!("{:indent$}{}:", "", label, indent = indent);

    let mut iter = entries.iter().peekable();

    while let Some(entry) = iter.next() {
        let is_last = iter.peek().is_none();
        let prefix = if is_last { "└──" } else { "├──" };

        println!("{:indent$}{} {}", "", prefix, entry, indent = indent);
    }
}
