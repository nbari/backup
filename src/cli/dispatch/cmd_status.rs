use crate::cli::{
    actions::Action,
    commands::{
        cmd_status::{allow_behind, max_age},
        validators::{byte_limit, positive_number},
    },
};
use anyhow::{Context, Result};
use clap::{ArgMatches, error::ErrorKind};
use std::collections::BTreeSet;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Status {
        name: matches
            .get_one::<String>("name")
            .cloned()
            .context("Name required")?,
        json: matches.get_flag("json"),
        losses: matches.get_flag("losses"),
        s3_limits: s3_limits(matches)?,
        max_age: max_age(matches),
        max_read_age: matches.get_one("max-read-age").copied(),
        allow_behind: allow_behind(matches),
    })
}

pub(super) fn s3_limits(matches: &ArgMatches) -> Result<Vec<(i64, u64)>> {
    let mut seen = BTreeSet::new();
    let invalid =
        |message: &str| clap::Error::raw(ErrorKind::ValueValidation, format!("{message}\n"));
    matches
        .get_occurrences::<String>("s3-limit")
        .into_iter()
        .flatten()
        .map(|mut pair| {
            let id = pair.next()
                .and_then(|value| positive_number(value))
                .and_then(|number| i64::try_from(number).ok())
                .ok_or_else(|| invalid("--s3-limit needs a positive whole destination number"))?;
            let bytes = pair.next()
                .and_then(|value| byte_limit(value))
                .ok_or_else(|| invalid("--s3-limit needs a positive whole byte count, optionally with K, M, G or T"))?;
            if !seen.insert(id) {
                return Err(invalid(&format!("More than one S3 limit for destination {id}")).into());
            }
            Ok((id, bytes))
        })
        .collect()
}
