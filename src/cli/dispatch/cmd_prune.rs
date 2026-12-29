use crate::{cli::actions::Action, engine::prune::Retention};
use anyhow::{Context, Result};
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    let count = |id| {
        matches
            .get_one::<u64>(id)
            .copied()
            .context("Missing prune count")
    };
    Ok(Action::Prune {
        yes: matches.get_flag("yes"),
        json: matches.get_flag("json"),
        abandon: matches
            .get_many::<i64>("abandon-delete")
            .map(|mut ids| {
                Ok::<_, anyhow::Error>([
                    *ids.next().context("Missing destination")?,
                    *ids.next().context("Missing attempt")?,
                ])
            })
            .transpose()?,
        name: matches
            .get_one::<String>("name")
            .cloned()
            .context("Name required")?,
        policy: Retention {
            last: count("keep-last")?,
            hourly: count("keep-hourly")?,
            daily: count("keep-daily")?,
            weekly: count("keep-weekly")?,
            monthly: count("keep-monthly")?,
            yearly: count("keep-yearly")?,
            within: matches.get_one("keep-within").copied(),
            keep_versions: matches
                .get_many::<i64>("keep-version")
                .map_or_else(Vec::new, |ids| ids.copied().collect()),
        },
        min_dead_percent: matches
            .get_one("min-dead-percent")
            .copied()
            .context("Missing dead byte percentage")?,
        max_repack: count("max-repack")?,
        s3_admin_config: matches.get_one("s3-admin-config").cloned(),
        deep: !matches.get_flag("sizes-only"),
        allow_large: matches.get_one("allow-large").copied(),
        wait: matches.get_flag("wait"),
        dry_run: matches.get_flag("dry-run"),
    })
}
