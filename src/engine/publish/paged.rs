//! A pending paged head is sent only from its anchored local evidence.

#[cfg_attr(not(test), allow(dead_code))]
mod new;
#[cfg(test)]
pub(in crate::engine) mod testing;
#[cfg(test)]
pub(super) use new::publish;

use super::{Kept, Outlet, PublicationDir, Publisher, Troubles, read_kept, state, sync_directory};
use crate::{
    db::sqlite::{CreditedPublication, PendingPagedPublication, Refused, SqliteCatalog},
    engine::catalog_pages::{Piece, head::Head, state::State},
    storage::{AlreadyThere, BlobStore, Generation, ObjectKey, spool::Spooled},
    utils::{format::escaped_path, hash::BlobDigest},
};
use anyhow::Result;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

pub(super) async fn resume(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    let mut troubles = Troubles::new();
    let mut cancelled_reuse = HashSet::new();
    for attempt in pending {
        let dest = attempt.publication.dest_id;
        let Some(outlet) = outlets.iter().find(|outlet| outlet.dest_id == dest) else {
            continue;
        };
        if attempt.publication.base.is_some() && cancelled_reuse.contains(&dest) {
            continue;
        }
        if let Some(failed) = send(publisher, outlet, attempt).await? {
            if matches!(failed, Failed::LostState) {
                cancelled_reuse.insert(dest);
            }
            if let Some(reason) = failed.report(outlet, attempt.generation, true) {
                troubles.push((dest, reason));
            }
        }
    }
    Ok(troubles)
}

enum Failed {
    LostState,
    LostBytes,
    Conflict(anyhow::Error),
    Refused(anyhow::Error),
    Uncertain(anyhow::Error),
}

impl Failed {
    fn remote(err: anyhow::Error) -> Self {
        if err.is::<AlreadyThere>() {
            Self::Conflict(err)
        } else {
            Self::Uncertain(err)
        }
    }

    fn report(&self, outlet: &Outlet<'_>, generation: u64, resuming: bool) -> Option<String> {
        let reason = match self {
            Self::LostState | Self::LostBytes if resuming => return None,
            Self::LostState => "its publication state is missing or invalid".to_owned(),
            Self::LostBytes => "its kept publication bytes are missing or invalid".to_owned(),
            Self::Conflict(err) => format!("another object has its name there: {err:#}"),
            Self::Refused(err) | Self::Uncertain(err) => format!("{err:#}"),
        };
        Some(format!(
            "cannot publish generation {generation} of the catalog at {}: {reason}",
            outlet.name
        ))
    }
}

struct Ready {
    generation: Generation,
    directory: PublicationDir,
    pieces: Vec<Piece>,
    manifest: Spooled,
    head: Vec<u8>,
}

fn head(attempt: PendingPagedPublication, destination: [u8; 16]) -> Result<Head> {
    Ok(Head {
        generation: Generation::new(attempt.generation)?,
        version: attempt.latest_version,
        destination,
        manifest: attempt.publication.manifest,
        image_commitment: attempt.image_commitment,
    })
}

async fn send(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    attempt: PendingPagedPublication,
) -> Result<Option<Failed>> {
    let (generation, dest) = (attempt.generation, outlet.dest_id);
    let failure = match ready(publisher, outlet, attempt).await? {
        Ok(ready) => match upload(publisher, outlet, attempt, ready).await? {
            None => return Ok(None),
            Some(failure) => failure,
        },
        Err(failure) => failure,
    };
    match failure {
        Failed::LostState => {
            publisher
                .recorder
                .call(move |records| records.require_fresh_publication(dest))
                .await?;
        }
        Failed::LostBytes | Failed::Conflict(_) | Failed::Refused(_) => {
            publisher
                .recorder
                .call(move |records| records.cancel_paged_publication(dest, generation))
                .await?;
        }
        Failed::Uncertain(_) => {}
    }
    Ok(Some(failure))
}

async fn ready(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    attempt: PendingPagedPublication,
) -> Result<Result<Ready, Failed>> {
    let (generation, bytes) = match head(attempt, outlet.ident)
        .and_then(|head| Ok((head.generation, head.encode(publisher.key)?)))
    {
        Ok(head) => head,
        Err(err) => return Ok(Err(Failed::Refused(err.context("cannot encode the head")))),
    };
    if blake3::hash(&bytes).as_bytes() != &attempt.publication.head {
        return Ok(Err(Failed::LostBytes));
    }
    let config = publisher.config_dir.to_path_buf();
    let name = publisher.name.to_owned();
    let scratch = publisher.scratch.clone();
    publisher
        .recorder
        .call(move |records| {
            let at = attempt.publication;
            let credit = if let Some(base) = at.base {
                let credit = records.credited_publications()?.into_iter().find(|credit| {
                    credit.dest_id == at.dest_id
                        && !credit.fresh_required
                        && credit.generation == base.generation
                        && credit.state_digest == Some(base.digest)
                });
                let Some(credit) = credit else {
                    return Ok(Err(Failed::LostState));
                };
                Some(credit)
            } else {
                None
            };
            let directory = match PublicationDir::open(&config, &name, false) {
                Ok(Some(directory)) => directory,
                Ok(None) if credit.is_some() => return Ok(Err(Failed::LostState)),
                Ok(None) => return Ok(Err(Failed::LostBytes)),
                Err(err) => return Ok(Err(Failed::Uncertain(err))),
            };
            Ok(read_attempt(
                directory,
                attempt,
                credit,
                &scratch,
                (generation, bytes),
            ))
        })
        .await
}

fn load(
    directory: &PublicationDir,
    scratch: &super::Scratch,
    dest: i64,
    generation: u64,
    anchor: [u8; 32],
    manifest: BlobDigest,
) -> Result<Option<State>> {
    let path = state::state_path(directory, dest, generation);
    state::load_state(&path, scratch, anchor, manifest)
        .map_err(|err| err.context(format!("cannot read {}", escaped_path(&path))))
}

fn read_attempt(
    directory: PublicationDir,
    attempt: PendingPagedPublication,
    credit: Option<CreditedPublication>,
    scratch: &super::Scratch,
    (numbered, head): (Generation, Vec<u8>),
) -> Result<Ready, Failed> {
    let (at, generation) = (attempt.publication, attempt.generation);
    let inherited = credit
        .zip(at.base)
        .map(|(credit, base)| {
            load(
                &directory,
                scratch,
                at.dest_id,
                base.generation,
                base.digest,
                credit.catalog,
            )
            .map_err(Failed::Uncertain)?
            .ok_or(Failed::LostState)
        })
        .transpose()?;
    let next = load(
        &directory,
        scratch,
        at.dest_id,
        generation,
        at.state_digest,
        at.manifest,
    )
    .map_err(Failed::Uncertain)?
    .ok_or(Failed::LostBytes)?;
    let pieces = new_pieces(next.pieces(), inherited.as_ref().map(State::pieces));
    let manifest = kept(
        &directory
            .path
            .join(state::manifest_name(at.dest_id, generation)),
        at.manifest,
        scratch,
    )?;
    // An interrupted keep can leave synced files named in an unsynced
    // directory. Make their names durable before the destination sees them.
    sync_directory(&directory.path).map_err(Failed::Uncertain)?;
    Ok(Ready {
        generation: numbered,
        directory,
        pieces,
        manifest,
        head,
    })
}

fn new_pieces(pieces: &[Piece], baseline: Option<&[Piece]>) -> Vec<Piece> {
    let inherited: HashSet<_> = baseline
        .unwrap_or_default()
        .iter()
        .map(|piece| piece.sealed)
        .collect();
    pieces
        .iter()
        .copied()
        .filter(|piece| !inherited.contains(&piece.sealed))
        .collect()
}

fn piece_path(directory: &PublicationDir, generation: u64, dest: i64, piece: Piece) -> PathBuf {
    directory.path.join(state::piece_name(
        generation,
        dest,
        &hex::encode(piece.sealed.hash),
    ))
}

fn kept(path: &Path, digest: BlobDigest, scratch: &super::Scratch) -> Result<Spooled, Failed> {
    match read_kept(path, digest, scratch) {
        Kept::Found(bytes) => Ok(bytes),
        Kept::Lost => Err(Failed::LostBytes),
        Kept::Unread(err) => Err(Failed::Uncertain(err)),
    }
}

async fn upload(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    attempt: PendingPagedPublication,
    ready: Ready,
) -> Result<Option<Failed>> {
    let (generation, at) = (attempt.generation, attempt.publication);
    for piece in ready.pieces {
        let path = piece_path(&ready.directory, generation, outlet.dest_id, piece);
        let scratch = publisher.scratch.clone();
        let bytes =
            tokio::task::spawn_blocking(move || kept(&path, piece.sealed, &scratch)).await?;
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(failure) => return Ok(Some(failure)),
        };
        if let Err(err) = outlet
            .store
            .create_spooled(&ObjectKey::CatalogPiece(piece.sealed), &bytes)
            .await
        {
            return Ok(Some(Failed::remote(err)));
        }
        #[cfg(test)]
        testing::hit(testing::Event::Piece(outlet.dest_id, piece.sealed))?;
    }
    if let Err(err) = outlet
        .store
        .create_spooled(&ObjectKey::CatalogManifest(at.manifest), &ready.manifest)
        .await
    {
        return Ok(Some(Failed::remote(err)));
    }
    #[cfg(test)]
    testing::hit(testing::Event::Manifest(outlet.dest_id))?;
    if let Err(err) = outlet
        .store
        .create_spooled(&ObjectKey::Head(ready.generation), &Spooled::of(ready.head))
        .await
    {
        return Ok(Some(Failed::remote(err)));
    }
    #[cfg(test)]
    testing::hit(testing::Event::Head(outlet.dest_id))?;
    let acknowledged = publisher
        .recorder
        .call(move |records| records.acknowledge(generation, at.dest_id, &at.head))
        .await;
    if let Err(err) = acknowledged {
        if err.is::<Refused>() {
            return Ok(Some(Failed::Refused(err)));
        }
        return Err(err);
    }
    #[cfg(test)]
    testing::hit(testing::Event::Acknowledged(outlet.dest_id))?;
    Ok(None)
}
