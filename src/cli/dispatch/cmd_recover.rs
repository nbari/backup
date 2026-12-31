use crate::cli::actions::Action;
use crate::{
    engine::recover::{ReadFrom, Selection},
    format1::text::CatalogCode,
};
use anyhow::{Context as _, Result, anyhow};
use clap::ArgMatches;

pub fn dispatch(matches: &ArgMatches) -> Result<Action> {
    Ok(Action::Recover {
        name: matches
            .get_one("name")
            .cloned()
            .ok_or_else(|| anyhow!("Name required"))?,
        from: matches
            .get_one("from")
            .cloned()
            .ok_or_else(|| anyhow!("A destination is required"))?,
        selection: selection(matches)?,
        reference: matches.get_one("reference").cloned(),
    })
}

pub(super) fn read_from(matches: &ArgMatches) -> Result<Option<ReadFrom>> {
    let Some(destination) = matches.get_one::<String>("from") else {
        return Ok(None);
    };
    Ok(Some(ReadFrom {
        destination: destination.clone(),
        reference: matches.get_one("reference").cloned(),
        selection: selection(matches)?,
    }))
}

fn selection(matches: &ArgMatches) -> Result<Selection> {
    Ok(Selection {
        generation: matches.get_one("generation").copied(),
        at_least: matches.get_one("at-least").copied(),
        exactly: matches
            .get_one::<String>("exactly")
            .map(|text| CatalogCode::parse(text))
            .transpose()
            .context("Invalid catalog code: check for a typing error")?,
    })
}
