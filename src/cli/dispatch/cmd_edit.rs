use crate::cli::{actions::Action, commands::validators};
use crate::db::sqlite::history::VersionEdit;
use anyhow::{Context, Result, ensure};
use clap::ArgMatches;
use std::{collections::BTreeMap, path::PathBuf};

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Edit {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Name required"))?,

        add_directories: matches
            .get_many::<PathBuf>("directory")
            .unwrap_or_default()
            .cloned()
            .collect(),

        add_files: matches
            .get_many::<PathBuf>("file")
            .unwrap_or_default()
            .cloned()
            .collect(),

        add_destinations: matches
            .get_many::<String>("to")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_directories: matches
            .get_many::<PathBuf>("rm-dir")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_files: matches
            .get_many::<PathBuf>("rm-file")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_destinations: matches
            .get_many::<String>("rm-to")
            .unwrap_or_default()
            .cloned()
            .collect(),

        remove_destination_ids: matches
            .get_many::<i64>("rm-id")
            .unwrap_or_default()
            .copied()
            .collect(),

        retention: validators::s3_retention_requests(matches)?
            .into_iter()
            .map(|(target, wanted)| (target, Some(wanted)))
            .chain(
                matches
                    .get_many::<String>("clear-s3-retention")
                    .unwrap_or_default()
                    .map(|target| (target.clone(), None)),
            )
            .collect(),
        size_limits: size_limits(matches)?,
        version_edits: version_edits(matches)?,

        add_recipient: matches.get_one::<String>("add-recipient").cloned(),
        remove_recipient: matches.get_one::<String>("rm-recipient").cloned(),
    })
}

fn version_edits(matches: &ArgMatches) -> Result<Vec<VersionEdit>> {
    let mut result = Vec::new();
    let mut labels = std::collections::BTreeSet::new();
    for mut pair in matches
        .get_occurrences::<String>("label")
        .into_iter()
        .flatten()
    {
        let version = pair
            .next()
            .and_then(|value| validators::positive_number(value))
            .and_then(|version| i64::try_from(version).ok())
            .context("--label requires a positive version number")?;
        let text = pair.next().context("--label requires text")?;
        crate::db::sqlite::history::label(text)?;
        ensure!(
            labels.insert(version),
            "More than one label edit for version {version}"
        );
        result.push(VersionEdit::Label(version, text.clone()));
    }
    let mut pins = std::collections::BTreeSet::new();
    for (option, pinned) in [("pin", true), ("unpin", false)] {
        for &version in matches.get_many::<i64>(option).into_iter().flatten() {
            ensure!(
                pins.insert(version),
                "More than one pin edit for version {version}"
            );
            result.push(VersionEdit::Pin(version, pinned));
        }
    }
    Ok(result)
}

fn size_limits(matches: &ArgMatches) -> Result<Vec<(i64, Option<u64>)>> {
    let mut limits = BTreeMap::new();
    for mut pair in matches
        .get_occurrences::<String>("size-limit")
        .into_iter()
        .flatten()
    {
        let id = pair
            .next()
            .and_then(|value| validators::positive_number(value))
            .and_then(|id| i64::try_from(id).ok())
            .context("--size-limit requires a positive destination number")?;
        let limit = pair
            .next()
            .and_then(|value| validators::byte_limit(value))
            .filter(|&limit| i64::try_from(limit).is_ok())
            .context("--size-limit requires a positive byte count within the catalog limit")?;
        ensure!(
            limits.insert(id, Some(limit)).is_none(),
            "More than one size limit for destination {id}"
        );
    }
    for &id in matches
        .get_many::<i64>("clear-size-limit")
        .into_iter()
        .flatten()
    {
        ensure!(
            limits.insert(id, None).is_none(),
            "More than one size limit edit for destination {id}"
        );
    }
    Ok(limits.into_iter().collect())
}
