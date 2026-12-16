//! The publication directory keeps bytes selected by SQLite. A state file
//! belongs to one destination and generation, even when pieces are shared.

use super::{Outlet, PublicationDir, Publisher, Troubles, remove_file, sync_directory};
use crate::{
    db::sqlite::{CreditedPublication, PendingPagedPublication, SqliteCatalog},
    engine::catalog_pages::state::{HEADER_LEN, State, checked_len},
    storage::spool::{Scratch, Spooled},
    utils::{format::escaped_path, hash::BlobDigest},
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashSet, TryReserveError},
    fs,
    io::{self, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub(in crate::engine) enum Evidence {
    Valid,
    Lost,
    Unread(anyhow::Error),
}

pub(in crate::engine) async fn credited_evidence(
    (config, name): (&Path, &str),
    scratch: &Scratch,
    credit: CreditedPublication,
) -> Evidence {
    let Some(digest) = credit.state_digest else {
        return Evidence::Valid;
    };
    read_evidence(
        (config, name),
        scratch,
        (credit.dest_id, credit.generation),
        digest,
        credit.catalog,
    )
    .await
}

async fn read_evidence(
    (config, name): (&Path, &str),
    scratch: &Scratch,
    (dest, generation): (i64, u64),
    digest: [u8; 32],
    manifest: BlobDigest,
) -> Evidence {
    let scratch = scratch.clone();
    let config = config.to_path_buf();
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        let directory = match PublicationDir::open(&config, &name, false) {
            Ok(Some(directory)) => directory,
            Ok(None) => return Evidence::Lost,
            Err(err) => return Evidence::Unread(err),
        };
        let path = state_path(&directory, dest, generation);
        match load_state(&path, &scratch, digest, manifest) {
            Ok(Some(_)) => Evidence::Valid,
            Ok(None) => Evidence::Lost,
            Err(err) => {
                Evidence::Unread(err.context(format!("cannot read {}", escaped_path(&path))))
            }
        }
    })
    .await
    .unwrap_or_else(|err| Evidence::Unread(err.into()))
}

// Copy and authenticate the exact bytes the planner will consume.
pub(super) fn load_state(
    path: &Path,
    scratch: &Scratch,
    digest: [u8; 32],
    manifest: BlobDigest,
) -> Result<Option<State>> {
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ELOOP) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() < HEADER_LEN as u64 {
        return Ok(None);
    }

    let mut header = [0; HEADER_LEN];
    file.read_exact(&mut header)?;
    let Ok(len) = checked_len(&header, manifest) else {
        return Ok(None);
    };
    if metadata.len() != len {
        return Ok(None);
    }

    let mut spool = scratch.bounded_spool(0);
    spool.write_all(&header)?;
    let remaining = len - HEADER_LEN as u64;
    if io::copy(&mut file.take(remaining + 1), &mut spool)? != remaining {
        return Err(anyhow!("publication state length changed during the read"));
    }
    match State::open(spool.finish(), digest, manifest) {
        Ok(state) => Ok(Some(state)),
        Err(err) if err.is::<io::Error>() || err.is::<TryReserveError>() => Err(err),
        Err(_) => Ok(None),
    }
}

pub(in crate::engine) async fn pending_state_evidence(
    at: (&Path, &str),
    scratch: &Scratch,
    pending: PendingPagedPublication,
) -> Evidence {
    let publication = pending.publication;
    read_evidence(
        at,
        scratch,
        (publication.dest_id, pending.generation),
        publication.state_digest,
        publication.manifest,
    )
    .await
}

pub(super) async fn pending_evidence(
    publisher: &Publisher<'_>,
    pending: PendingPagedPublication,
    credits: &[CreditedPublication],
) -> Evidence {
    let at = (publisher.config_dir, publisher.name);
    let publication = pending.publication;
    let own = pending_state_evidence(at, publisher.scratch, pending).await;
    let (Evidence::Valid, Some(base)) = (&own, publication.base) else {
        return own;
    };
    let Some(credit) = credits.iter().find(|credit| {
        credit.dest_id == publication.dest_id
            && !credit.fresh_required
            && credit.generation == base.generation
            && credit.state_digest == Some(base.digest)
    }) else {
        return Evidence::Lost;
    };
    credited_evidence(at, publisher.scratch, *credit).await
}

/// Take off credit, preserving pending attempts whose checked state was
/// built from fresh pieces. The ledger cancels the rest with the withdrawal.
pub(in crate::engine) async fn withdraw_publication_credit(
    ((config, name), scratch): ((&Path, &str), &Scratch),
    recorder: &super::Recorder,
    credit: CreditedPublication,
) -> Result<()> {
    let pending = recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    let mut independent = Vec::new();
    for at in pending.into_iter().filter(|at| {
        at.generation > credit.generation
            && at.publication.dest_id == credit.dest_id
            && at.publication.base.is_none()
    }) {
        if let Evidence::Valid = read_evidence(
            (config, name),
            scratch,
            (credit.dest_id, at.generation),
            at.publication.state_digest,
            at.publication.manifest,
        )
        .await
        {
            independent.push(at.generation);
        }
    }
    recorder
        .call(move |records| {
            records.withdraw_credit(credit.dest_id, credit.generation, &independent)
        })
        .await
}

/// Discover lost local baselines before a new publication is planned.
pub(super) async fn check_baselines(
    publisher: &Publisher<'_>,
    outlets: &[&Outlet<'_>],
) -> Result<Troubles> {
    let credits = publisher
        .recorder
        .call(SqliteCatalog::credited_publications)
        .await?;
    let mut troubles = Vec::new();
    for credit in credits
        .into_iter()
        .filter(|credit| credit.state_digest.is_some() && !credit.fresh_required)
    {
        let Some(outlet) = outlets
            .iter()
            .find(|outlet| outlet.dest_id == credit.dest_id)
        else {
            continue;
        };
        let at = (publisher.config_dir, publisher.name);
        match credited_evidence(at, publisher.scratch, credit).await {
            Evidence::Valid => {}
            Evidence::Lost => {
                publisher
                    .recorder
                    .call(move |catalog| catalog.require_fresh_publication(credit.dest_id, None))
                    .await?;
            }
            Evidence::Unread(err) => troubles.push((
                credit.dest_id,
                format!("cannot publish the catalog at {}: {err:#}", outlet.name),
            )),
        }
    }
    Ok(troubles)
}

pub(super) fn state_path(
    directory: &PublicationDir,
    dest: i64,
    generation: u64,
) -> std::path::PathBuf {
    directory.path.join(state_name(dest, generation))
}

fn state_name(dest: i64, generation: u64) -> String {
    format!("{generation}.{dest}.state")
}

fn manifest_name(dest: i64, generation: u64) -> String {
    format!("{generation}.{dest}.manifest")
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn keep_state(
    directory: &PublicationDir,
    dest: i64,
    generation: u64,
    state: &Spooled,
) -> Result<()> {
    directory.keep_file(&state_path(directory, dest, generation), state)
}

pub(super) fn sweep(directory: &PublicationDir, catalog: &SqliteCatalog) -> Result<()> {
    let mut kept = HashSet::new();
    for (dest, generation, pending) in catalog.kept_paged_publications()? {
        kept.insert(state_name(dest, generation));
        if pending {
            kept.insert(manifest_name(dest, generation));
        }
    }
    let mut removed = false;
    for entry in fs::read_dir(&directory.path)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| is_per_destination(name) && !kept.contains(name))
        {
            match remove_file(&entry.path()) {
                Ok(()) => removed = true,
                Err(err) => tracing::warn!("{err:#}"),
            }
        }
    }
    if removed {
        sync_directory(&directory.path)?;
    }
    Ok(())
}

fn is_per_destination(name: &str) -> bool {
    let Some((generation, rest)) = name.split_once('.') else {
        return false;
    };
    let Some((dest, kind)) = rest.split_once('.') else {
        return false;
    };
    let (Ok(generation), Ok(dest)) = (generation.parse::<u64>(), dest.parse::<i64>()) else {
        return false;
    };
    name == match kind {
        "state" => state_name(dest, generation),
        "manifest" => manifest_name(dest, generation),
        _ => return false,
    }
}
