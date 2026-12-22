//! Substitute a newer catalog between live playback and the fresh read.
use super::super::{STEP, commit_state, create_metadata_schema};
use crate::utils::format::escaped_path;
use anyhow::{Context as _, Result};
use std::path::Path;

pub(super) fn prepare(root: &Path, case: &str) -> Result<()> {
    let path = root.join("t.db");
    create_metadata_schema(&path)?;
    commit_state(root, "newer")?;
    let conn = rusqlite::Connection::open(path)?;
    match case {
        "newer" => conn.execute_batch("DELETE FROM Config")?,
        "newer-invalid" => conn.execute_batch("UPDATE Config SET value = '07.1.0'")?,
        "newer-hint" => {}
        other => anyhow::bail!("Unknown newer case {other}"),
    }
    Ok(())
}

pub(super) fn check(main: &Path, err: &anyhow::Error, case: &str) -> Result<()> {
    let trial = STEP.current;
    let live = trial + 1;
    let note = if case == "newer-hint" {
        format!("; the catalog reports that format {live} needs backup 7.1.0 or later")
    } else {
        String::new()
    };
    // The trial's space estimate varies with the available disk space.
    let warning = err.to_string();
    let (_, space) = warning
        .split_once("\nRollback trial: ")
        .context("Missing space estimate")?;
    assert_eq!(
        format!("{err:#}"),
        format!(
            "Post-write failure at {}: the live catalog may have been rolled back. Leave the catalog and its sidecars together. Nothing is retried. Private trial: format {trial}.\nRollback trial: {space}: Live rollback classification Newer({live}) differs from private trial Current (format {trial}){note}",
            escaped_path(main)
        )
    );
    Ok(())
}
