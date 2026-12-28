use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    db::sqlite::DestinationSeal,
    engine::view::{
        Reading, ViewTarget, build_tree, load_snapshot, parse_target, render_lines, resolve_file,
        version_seals,
    },
    utils::format::escaped_path,
};
use anyhow::Result;
use std::path::Path;

/// Handle the view action.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be read.
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::View {
        name,
        depth,
        version,
        target,
        literal,
    } = action
    {
        let reading = Reading::from_literal(literal);
        match target.as_deref().map(parse_target).transpose()? {
            Some(ViewTarget::Id(id)) => show_file(globals, &name, version, id)?,
            Some(ViewTarget::Path(root)) => {
                list_tree(globals, &name, version, depth, Some((&root, reading)))?;
            }
            None => list_tree(globals, &name, version, depth, None)?,
        }
    }

    Ok(())
}

fn list_tree(
    globals: &GlobalArgs,
    name: &str,
    version: Option<i64>,
    depth: usize,
    root: Option<(&Path, Reading)>,
) -> Result<()> {
    let Some(snapshot) = load_snapshot(&globals.home, name, version, root)? else {
        println!(
            "No completed snapshot for \"{name}\" yet — run `backup run {name}` (a previous run may have been interrupted)."
        );
        return Ok(());
    };

    if !globals.quiet {
        println!("Backup: {name}");
        println!(
            "Version: {}{}",
            snapshot.version,
            format_timestamp(snapshot.timestamp)
        );
        if let Some(root) = &snapshot.root {
            println!("Path: {}", escaped_path(root));
        }
        for line in seal_lines(&snapshot.seals) {
            println!("{line}");
        }
        println!();
    }

    if snapshot.entries.is_empty() {
        match &snapshot.root {
            Some(root) => println!(
                "(no files under {} in version {})",
                escaped_path(root),
                snapshot.version
            ),
            None => println!("(no files in version {})", snapshot.version),
        }
        return Ok(());
    }

    let tree = build_tree(&snapshot.entries);
    for line in render_lines(&tree, depth) {
        println!("{line}");
    }

    Ok(())
}

fn show_file(globals: &GlobalArgs, name: &str, version: Option<i64>, id: i64) -> Result<()> {
    let Some((resolved_version, path)) = resolve_file(&globals.home, name, version, id)? else {
        println!("No snapshots recorded for \"{name}\". Run `backup run {name}` first.");
        return Ok(());
    };

    match path {
        Some(path) => {
            println!("File #{id} (version {resolved_version}):");
            println!("  {}", escaped_path(&path));
            println!("Would restore to: {}", escaped_path(&path));
            // A file is restored with its version: from a destination that holds
            // the version in full.
            if let Some((_, seals)) = version_seals(&globals.home, name, Some(resolved_version))? {
                for line in seal_lines(&seals) {
                    println!("{line}");
                }
            }
        }
        None => println!("No file with id {id} in version {resolved_version}."),
    }

    Ok(())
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
