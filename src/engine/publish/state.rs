//! The publication directory keeps bytes selected by SQLite. A state file
//! belongs to one destination and generation, even when pieces are shared.

use super::{PublicationDir, open_kept_file, remove_file, sync_directory};
use crate::storage::ObjectKey;
use crate::{
    db::sqlite::{CreditedPublication, PendingPagedPublication, SqliteCatalog},
    engine::catalog_pages::state::{Closure, HEADER_LEN, State, checked_len},
    storage::{
        Generation,
        spool::{Scratch, Spool, Spooled},
    },
    utils::{format::escaped_path, hash::BlobDigest},
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashSet, TryReserveError},
    fs,
    io::{self, Read as _, Write as _},
    path::Path,
};

pub(in crate::engine) enum Evidence<T = ()> {
    Valid(T),
    Lost,
    Unread(anyhow::Error),
}

pub(in crate::engine) async fn credited_closure(
    at: (&Path, &str),
    scratch: &Scratch,
    credit: CreditedPublication,
) -> Evidence<Closure> {
    read_evidence(
        at,
        scratch,
        (credit.dest_id, credit.generation),
        credit.state_digest,
        credit.manifest,
    )
    .await
}

impl Evidence<Closure> {
    fn without_closure(self) -> Evidence {
        match self {
            Self::Valid(_) => Evidence::Valid(()),
            Self::Lost => Evidence::Lost,
            Self::Unread(err) => Evidence::Unread(err),
        }
    }
}

async fn read_evidence(
    (config, name): (&Path, &str),
    scratch: &Scratch,
    (dest, generation): (i64, u64),
    digest: [u8; 32],
    manifest: BlobDigest,
) -> Evidence<Closure> {
    let scratch = scratch.clone();
    let config = config.to_path_buf();
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        read_local_evidence(
            (&config, &name),
            &scratch,
            (dest, generation),
            digest,
            manifest,
        )
    })
    .await
    .unwrap_or_else(|err| Evidence::Unread(err.into()))
}

fn read_local_evidence(
    (config, name): (&Path, &str),
    scratch: &Scratch,
    (dest, generation): (i64, u64),
    digest: [u8; 32],
    manifest: BlobDigest,
) -> Evidence<Closure> {
    let directory = match PublicationDir::open(config, name, false) {
        Ok(Some(directory)) => directory,
        Ok(None) => return Evidence::Lost,
        Err(err) => return Evidence::Unread(err),
    };
    let path = state_path(&directory, dest, generation);
    let closure = read_state(&path, manifest, scratch.spool()).and_then(|bytes| {
        checked_state(bytes, |bytes| {
            Closure::open(bytes, digest, manifest, scratch)
        })
    });
    match closure {
        Ok(Some(closure)) => Evidence::Valid(closure),
        Ok(None) => Evidence::Lost,
        Err(err) => Evidence::Unread(err.context(format!("cannot read {}", escaped_path(&path)))),
    }
}

pub(crate) fn preview_closure(
    at: (&Path, &str),
    scratch: &Scratch,
    (dest, generation, anchor, manifest): (i64, u64, [u8; 32], BlobDigest),
    visit: impl FnMut(ObjectKey) -> Result<()>,
) -> Result<Option<String>> {
    Ok(
        match visit_objects(
            read_local_evidence(at, scratch, (dest, generation), anchor, manifest),
            generation,
            manifest,
            visit,
        )? {
            Evidence::Valid(()) => None,
            Evidence::Lost => Some("local closure evidence is missing or invalid".into()),
            Evidence::Unread(error) => Some(format!("{error:#}")),
        },
    )
}

// Copy and authenticate the exact bytes the planner will consume.
pub(super) fn load_state(
    path: &Path,
    scratch: &Scratch,
    digest: [u8; 32],
    manifest: BlobDigest,
) -> Result<Option<State>> {
    checked_state(
        read_state(path, manifest, scratch.bounded_spool(0))?,
        |bytes| State::open(bytes, digest, manifest, scratch),
    )
}

fn read_state(path: &Path, manifest: BlobDigest, mut spool: Spool) -> Result<Option<Spooled>> {
    let Some((mut file, file_len)) = open_kept_file(path)? else {
        return Ok(None);
    };
    if file_len < HEADER_LEN as u64 {
        return Ok(None);
    }

    let mut header = [0; HEADER_LEN];
    file.read_exact(&mut header)?;
    let Ok(len) = checked_len(&header, manifest) else {
        return Ok(None);
    };
    if file_len != len {
        return Ok(None);
    }

    spool.write_all(&header)?;
    let remaining = len - HEADER_LEN as u64;
    if io::copy(&mut file.take(remaining + 1), &mut spool)? != remaining {
        return Err(anyhow!("publication state length changed during the read"));
    }
    Ok(Some(spool.finish()))
}

fn checked_state<T>(
    bytes: Option<Spooled>,
    open: impl FnOnce(Spooled) -> Result<T>,
) -> Result<Option<T>> {
    let Some(bytes) = bytes else { return Ok(None) };
    match open(bytes) {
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
    .without_closure()
}

/// Visit a closure's typed objects in dictionary order, without keeping a
/// list of pieces in memory. The caller can page them into its own index.
pub(in crate::engine) async fn visit_closure_objects(
    at: (&Path, &str),
    scratch: &Scratch,
    (dest, generation, anchor, manifest): (i64, u64, [u8; 32], BlobDigest),
    visit: impl FnMut(ObjectKey) -> Result<()>,
) -> Result<Evidence> {
    let evidence = read_evidence(at, scratch, (dest, generation), anchor, manifest).await;
    visit_objects(evidence, generation, manifest, visit)
}

fn visit_objects(
    evidence: Evidence<Closure>,
    generation: u64,
    manifest: BlobDigest,
    mut visit: impl FnMut(ObjectKey) -> Result<()>,
) -> Result<Evidence> {
    let closure = match evidence {
        Evidence::Valid(closure) => closure,
        Evidence::Lost => return Ok(Evidence::Lost),
        Evidence::Unread(err) => return Ok(Evidence::Unread(err)),
    };
    visit(ObjectKey::Head(Generation::new(generation)?))?;
    visit(ObjectKey::CatalogManifest(manifest))?;
    for piece in closure.pieces() {
        visit(ObjectKey::CatalogPiece(piece?.sealed))?;
    }
    Ok(Evidence::Valid(()))
}

/// Take off credit, preserving pending attempts whose checked state uses
/// fresh pieces and names none of the confirmed losses. The ledger cancels
/// the rest with the withdrawal.
pub(in crate::engine) async fn withdraw_publication_credit(
    ((config, name), scratch): ((&Path, &str), &Scratch),
    recorder: &super::Recorder,
    credit: CreditedPublication,
    lost_pieces: Option<&Spooled>,
) -> Result<()> {
    let pending = recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    let mut independent = Vec::new();
    for at in pending.into_iter().filter(|at| {
        at.generation > credit.generation
            && at.publication.dest_id == credit.dest_id
            && at.publication.base.is_none()
            && lost_pieces.is_some()
    }) {
        if let Evidence::Valid(closure) = read_evidence(
            (config, name),
            scratch,
            (credit.dest_id, at.generation),
            at.publication.state_digest,
            at.publication.manifest,
        )
        .await
            && lost_pieces.is_some_and(|lost| matches!(closure.uses_lost_piece(lost), Ok(false)))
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

pub(super) fn manifest_name(dest: i64, generation: u64) -> String {
    format!("{generation}.{dest}.manifest")
}

/// The head of a pending attempt, kept as it was made: whatever the catalog
/// holds by the time the attempt is resumed, it sends this head.
pub(super) fn head_name(dest: i64, generation: u64) -> String {
    format!("{generation}.{dest}.head")
}

pub(super) fn sweep(
    directory: &PublicationDir,
    catalog: &SqliteCatalog,
    ordinary: &[i64],
) -> Result<()> {
    // R2 can refuse an old head delete. Keep its map until prune knows
    // which heads survived. An edit or a skipped store cannot rule R2 out.
    let extra: HashSet<_> = catalog
        .destinations()?
        .into_iter()
        .filter(|at| at.kind == crate::storage::DestinationKind::S3 && !ordinary.contains(&at.id))
        .map(|at| at.id)
        .collect();
    let mut kept = HashSet::new();
    let mut attempts = HashSet::new();
    for (dest, generation, pending) in catalog.kept_paged_publications()? {
        kept.insert(state_name(dest, generation));
        if pending {
            kept.insert(manifest_name(dest, generation));
            kept.insert(head_name(dest, generation));
            attempts.insert((generation, dest));
        }
    }
    let mut removed = false;
    for entry in fs::read_dir(&directory.path)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|name| {
            is_copying(name)
                || is_per_destination(name)
                    && !kept.contains(name)
                    && !state_owner(name).is_some_and(|(dest, _)| extra.contains(&dest))
                || piece_owner(name).is_some_and(|(generation, owner)| {
                    owner.is_none_or(|dest| !attempts.contains(&(generation, dest)))
                })
        }) {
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

fn state_owner(name: &str) -> Option<(i64, u64)> {
    let (generation, dest) = name.strip_suffix(".state")?.split_once('.')?;
    let dest = dest.parse().ok()?;
    let generation = Generation::from_name(generation).ok()?.get();
    (state_name(dest, generation) == name).then_some((dest, generation))
}

/// After a complete head inventory, only the checked heads need local
/// evidence. Never touch another destination's files.
pub(in crate::engine) fn release_old_states(
    at: (&Path, &str),
    dest: i64,
    keep: impl Fn(u64) -> Result<bool>,
) -> Result<()> {
    let Some(directory) = PublicationDir::open(at.0, at.1, false)? else {
        return Ok(());
    };
    let mut removed = false;
    for entry in fs::read_dir(&directory.path)? {
        let entry = entry?;
        if let Some((owner, generation)) = entry.file_name().to_str().and_then(state_owner)
            && owner == dest
            && !keep(generation)?
        {
            remove_file(&entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_directory(&directory.path)?;
    }
    Ok(())
}

const COPYING: &str = ".copying";

/// The temporary name a kept file is copied to before it is renamed into
/// place.
pub(super) fn copying(kept: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let mut name = kept
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?
        .to_os_string();
    name.push(COPYING);
    Ok(kept.with_file_name(name))
}

/// A copy stopped before it was renamed into place: never needed again.
fn is_copying(name: &str) -> bool {
    name.strip_suffix(COPYING)
        .is_some_and(|kept| is_per_destination(kept) || piece_owner(kept).is_some())
}

fn is_per_destination(name: &str) -> bool {
    let Some((generation, rest)) = name.split_once('.') else {
        return false;
    };
    let Some((dest, kind)) = rest.split_once('.') else {
        return false;
    };
    let (Ok(generation), Ok(dest)) = (Generation::from_name(generation), dest.parse::<i64>())
    else {
        return false;
    };
    name == match kind {
        "state" => state_name(dest, generation.get()),
        "manifest" => manifest_name(dest, generation.get()),
        "head" => head_name(dest, generation.get()),
        _ => return false,
    }
}

// The publisher links each newly sealed piece into each attempt that needs it.
// The shared name is used only while installing the per-destination files.
fn piece_owner(name: &str) -> Option<(u64, Option<i64>)> {
    let (generation, rest) = name.strip_suffix(".piece")?.split_once('.')?;
    let (dest, hash) = rest.split_once('.')?;
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return None;
    }
    let generation = Generation::from_name(generation).ok()?.get();
    if dest == "shared" {
        return (shared_piece_name(generation, hash) == name).then_some((generation, None));
    }
    let dest = dest.parse::<i64>().ok()?;
    (piece_name(generation, dest, hash) == name).then_some((generation, Some(dest)))
}

pub(super) fn shared_piece_name(generation: u64, hash: &str) -> String {
    format!("{generation}.shared.{hash}.piece")
}

pub(super) fn piece_name(generation: u64, dest: i64, hash: &str) -> String {
    format!("{generation}.{dest}.{hash}.piece")
}
