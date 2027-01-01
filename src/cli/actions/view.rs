use super::output::Output;
use crate::{
    cli::{
        actions::{
            Action,
            progress::Display,
            recover::{ask, confirm_read, read_from_with},
        },
        globals::GlobalArgs,
    },
    db::sqlite::{DestinationSeal, ViewEntry, history::VersionRequest},
    engine::view::{
        Reading, Snapshot, ViewTarget, build_tree, load_snapshot, parse_target, render_lines,
        resolve_entry, snapshot_in, version_seals,
    },
    utils::format::escaped_path,
};
use anyhow::{Context as _, Result};
use std::{
    io::{self, Write},
    path::Path,
};

/// Handle the view action.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be read.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let mut out = Output::stdout();
    let progress = Display::start(&action, globals.quiet);
    if let Action::View {
        name,
        depth,
        version,
        target,
        literal,
        from,
        temp_dir,
    } = action
    {
        let reading = Reading::from_literal(literal);
        let target = target.as_deref().map(parse_target).transpose()?;
        if let Some(from) = from {
            if let Some(reference) = &from.reference {
                crate::format1::sign::BackupId::from_reference_text(reference)?;
            }
            let mut phrase = ask(&name, from.reference.is_some())()?;
            if phrase
                .trim_start()
                .get(..13)
                .is_some_and(|p| p.eq_ignore_ascii_case("backup-browse"))
            {
                let key = crate::format1::text::BrowseCredential::parse(
                    crate::format1::text::SecretText::new(std::mem::take(&mut *phrase)),
                )?;
                let root = match target.as_ref() {
                    Some(ViewTarget::Path(root)) => Some((root.as_path(), reading)),
                    _ => None,
                };
                let id = if let Some(ViewTarget::Id(id)) = &target {
                    Some(*id)
                } else {
                    None
                };
                let snapshot = Box::pin(from.browse(
                    &globals.home,
                    temp_dir.as_deref(),
                    key,
                    async |t| confirm_read(globals, &name, t).await,
                    |names| crate::engine::view::browse_snapshot(names, version, root, id),
                ))
                .await?;
                drop(progress);
                if let Some(ViewTarget::Id(id)) = target {
                    print_file(
                        &mut out,
                        id,
                        snapshot.version,
                        snapshot.entries.iter().find(|e| e.id == id),
                    )?;
                } else {
                    print_tree(&mut out, &name, depth, &snapshot, globals.quiet, false)?;
                }
                return out.finish(Ok(()));
            }
            let backup = read_from_with(
                &from,
                globals,
                &name,
                temp_dir.as_deref(),
                progress.as_ref().map(|display| display.counts().as_ref()),
                || Ok(phrase),
            )
            .await?;
            drop(progress);
            let result = print_published(
                &backup,
                &mut out,
                globals,
                &name,
                depth,
                target.as_ref(),
                (version, reading),
            );
            return out.finish(backup.finish(result));
        }
        match target {
            Some(ViewTarget::Id(id)) => show_file(&mut out, globals, &name, version, id)?,
            Some(ViewTarget::Path(root)) => {
                list_tree(
                    &mut out,
                    globals,
                    &name,
                    version,
                    depth,
                    Some((&root, reading)),
                )?;
            }
            None => list_tree(&mut out, globals, &name, version, depth, None)?,
        }
    }

    out.finish(Ok(()))
}

fn print_published(
    backup: &crate::engine::recover::ReadBackup,
    out: &mut Output,
    globals: &GlobalArgs,
    name: &str,
    depth: usize,
    target: Option<&ViewTarget>,
    (version, reading): (VersionRequest, Reading),
) -> Result<()> {
    let version = backup
        .catalog
        .selected_version(name, &version)?
        .context("The published catalog has no completed version")?;
    if let Some(warning) = backup.version_notice(version)? {
        let _ = writeln!(io::stderr(), "{warning}");
    }
    match target {
        Some(ViewTarget::Id(id)) => {
            let entry = backup.catalog.view_entry_at_version(*id, version)?;
            print_file(out, *id, version, entry.as_ref())?;
        }
        path => {
            let root = match path {
                Some(ViewTarget::Path(root)) => Some((root.as_path(), reading)),
                _ => None,
            };
            let snapshot = snapshot_in(&backup.catalog, version, root)?;
            print_tree(out, name, depth, &snapshot, globals.quiet, false)?;
        }
    }
    Ok(())
}

fn list_tree(
    out: &mut Output,
    globals: &GlobalArgs,
    name: &str,
    version: VersionRequest,
    depth: usize,
    root: Option<(&Path, Reading)>,
) -> Result<()> {
    let Some(snapshot) = load_snapshot(&globals.home, name, version, root)? else {
        out.line(format_args!(
            "No completed snapshot for \"{name}\" yet — run `backup run {name}` (a previous run may have been interrupted)."
        ));
        return Ok(());
    };

    print_tree(out, name, depth, &snapshot, globals.quiet, true)?;
    Ok(())
}

fn print_tree(
    out: &mut Output,
    name: &str,
    depth: usize,
    snapshot: &Snapshot,
    quiet: bool,
    show_seals: bool,
) -> io::Result<()> {
    if !quiet {
        writeln!(out, "Backup: {name}")?;
        writeln!(
            out,
            "Version: {}{}",
            snapshot.version,
            format_timestamp(snapshot.timestamp)
        )?;
        if let Some(history) = &snapshot.history {
            if let Some(label) = &history.label {
                writeln!(out, "Label: {}", crate::utils::format::escaped_text(label))?;
            }
            if history.pinned {
                writeln!(out, "Pinned")?;
            }
            let carried = snapshot
                .entries
                .iter()
                .filter(|entry| entry.state >= 2)
                .count();
            if carried != 0 {
                writeln!(
                    out,
                    "{carried} listed file(s) carried from earlier versions"
                )?;
            }
            if history.files_unread != 0 {
                writeln!(
                    out,
                    "{} unread path(s) in this version",
                    history.files_unread
                )?;
            }
        }
        if let Some(root) = &snapshot.root {
            writeln!(out, "Path: {}", escaped_path(root))?;
        }
        if show_seals {
            for line in seal_lines(&snapshot.seals) {
                writeln!(out, "{line}")?;
            }
        }
        writeln!(out)?;
    }

    if snapshot.entries.is_empty() {
        return match &snapshot.root {
            Some(root) => writeln!(
                out,
                "(no files under {} in version {})",
                escaped_path(root),
                snapshot.version
            ),
            None => writeln!(out, "(no files in version {})", snapshot.version),
        };
    }

    if depth != 0 {
        // A depth limit can hide individual file annotations.
        let torn = snapshot
            .entries
            .iter()
            .filter(|entry| entry.torn)
            .map(|entry| entry.path.clone())
            .collect();
        let _ = super::warn_torn_selection(snapshot.version, &torn, &mut io::stderr());
    }
    let tree = build_tree(&snapshot.entries);
    for line in render_lines(&tree, depth) {
        writeln!(out, "{line}")?;
    }
    out.flush()
}

fn show_file(
    out: &mut Output,
    globals: &GlobalArgs,
    name: &str,
    version: VersionRequest,
    id: i64,
) -> Result<()> {
    let Some((resolved_version, entry)) = resolve_entry(&globals.home, name, version, id)? else {
        out.line(format_args!(
            "No snapshots recorded for \"{name}\". Run `backup run {name}` first."
        ));
        return Ok(());
    };

    print_file(out, id, resolved_version, entry.as_ref())?;
    if entry.is_some()
        && let Some((_, seals)) = version_seals(&globals.home, name, Some(resolved_version))?
    {
        for line in seal_lines(&seals) {
            out.line(format_args!("{line}"));
        }
    }
    Ok(())
}

fn print_file(
    out: &mut Output,
    id: i64,
    version: i64,
    entry: Option<&ViewEntry>,
) -> io::Result<()> {
    if let Some(entry) = entry {
        let path = &entry.path;
        writeln!(out, "File #{id} (version {version}):")?;
        writeln!(out, "  {}", escaped_path(path))?;
        writeln!(out, "  {} bytes", entry.size)?;
        if entry.torn {
            writeln!(
                out,
                "  Changed while being read. The saved bytes may mix different states."
            )?;
        }
        if entry.state >= 2 {
            writeln!(out, "  Carried from an earlier version.")?;
        }
        writeln!(out, "Would restore to: {}", escaped_path(path))?;
    } else {
        writeln!(out, "No file with id {id} in version {version}.")?;
    }
    out.flush()
}

/// Where a version can be restored from: one line per configured destination,
/// below a heading. A destination holds a version once all its chunks are
/// stored there; it can be restored from there with this catalog. The version
/// can be recovered from there alone, without this catalog, once it is sealed
/// there: a catalog that has it is published there too.
pub(crate) fn seal_lines(seals: &[DestinationSeal]) -> Vec<String> {
    if seals.is_empty() {
        return vec!["Restorable from: nowhere (no destination configured)".to_string()];
    }

    let mut lines = vec!["Restorable from:".to_string()];
    for seal in seals {
        let state = match (seal.held_at, seal.sealed) {
            (Some(held_at), true) => format!(
                "yes{}, also from there alone",
                format_timestamp(Some(held_at))
            ),
            (Some(held_at), false) => format!(
                "yes{}, with this catalog; not yet recoverable from there alone",
                format_timestamp(Some(held_at))
            ),
            (None, _) => "no (chunks of this version are missing)".to_string(),
        };
        lines.push(format!(
            "  {}: {state}",
            crate::utils::format::escaped_text(&seal.label())
        ));
    }

    lines
}

fn format_timestamp(timestamp: Option<i64>) -> String {
    timestamp
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .map_or_default(|ts| format!(" ({})", ts.strftime("%Y-%m-%d %H:%M:%S UTC")))
}

#[cfg(test)]
mod tests {
    use super::{format_timestamp, seal_lines};
    use crate::db::sqlite::DestinationSeal;

    #[test]
    fn each_destination_says_whether_the_version_is_restorable_from_it() {
        let seal = |dest_id, target: &str, held_at, sealed| DestinationSeal {
            dest_id,
            kind: crate::storage::DestinationKind::of_target(target),
            target: target.to_string(),
            held_at,
            sealed,
        };

        assert_eq!(
            seal_lines(&[
                seal(1, "/mnt/a", Some(0), true),
                seal(2, "/mnt/b", Some(0), false),
                seal(3, "s3://host/bucket/c", None, false),
                seal(4, "s3://key:SECRET@host/bucket", None, false),
            ]),
            vec![
                "Restorable from:",
                "  /mnt/a: yes (1970-01-01 00:00:00 UTC), also from there alone",
                "  /mnt/b: yes (1970-01-01 00:00:00 UTC), with this catalog; not yet \
                 recoverable from there alone",
                "  s3://host/bucket/c: no (chunks of this version are missing)",
                "  S3 destination #4: no (chunks of this version are missing)",
            ]
        );
        assert_eq!(
            seal_lines(&[]),
            vec!["Restorable from: nowhere (no destination configured)"]
        );
    }

    #[test]
    fn formats_timestamp_in_utc() {
        assert_eq!(format_timestamp(Some(0)), " (1970-01-01 00:00:00 UTC)");
        assert_eq!(
            format_timestamp(Some(1_780_931_696)),
            " (2026-06-08 15:14:56 UTC)"
        );
    }

    #[test]
    fn missing_or_out_of_range_timestamp_is_empty() {
        assert_eq!(format_timestamp(None), "");
        assert_eq!(format_timestamp(Some(i64::MAX)), "");
    }
}
