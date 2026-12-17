//! A pending paged head is sent only from its anchored local evidence.

mod new;
#[cfg(test)]
pub(in crate::engine) mod testing;
pub(crate) use new::publish;

use super::{Outlet, PublicationDir, Publisher, Troubles, open_kept_file, state, sync_directory};
use crate::{
    db::sqlite::{CreditedPublication, PendingPagedPublication, Refused, SqliteCatalog},
    engine::catalog_pages::{Piece, head::Head, state::State},
    storage::{AlreadyThere, BlobStore, Generation, ObjectKey, spool::Spooled},
    utils::{format::escaped_path, hash::BlobDigest},
};
use anyhow::{Result, anyhow};
use futures::future::join_all;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read as _},
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) async fn resume(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    let mut troubles = Troubles::new();
    let mut cancelled_reuse = HashSet::new();
    for generation in pending.chunk_by(|a, b| a.generation == b.generation) {
        let group = generation
            .iter()
            .filter_map(|&attempt| {
                let dest = attempt.publication.dest_id;
                if attempt.publication.base.is_some() && cancelled_reuse.contains(&dest) {
                    return None;
                }
                let outlet = outlets.iter().find(|outlet| outlet.dest_id == dest)?;
                Some((outlet, attempt))
            })
            .collect();
        for (outlet, at, failure) in send(publisher, group).await? {
            let Some(failure) = failure else { continue };
            if matches!(failure, Failed::LostState) {
                cancelled_reuse.insert(outlet.dest_id);
            }
            if let Some(reason) = failure.report(outlet, at.generation, true) {
                troubles.push((outlet.dest_id, reason));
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

struct Sending<'a> {
    outlet: &'a Outlet<'a>,
    attempt: PendingPagedPublication,
    ready: Ready,
    pieces: Arc<[Piece]>,
    remaining: usize,
    failure: Option<Failed>,
}

impl Sending<'_> {
    fn next_piece(&self) -> Option<&Piece> {
        self.remaining
            .checked_sub(1)
            .and_then(|index| self.pieces.get(index))
    }
}

type Sent<'a> = (&'a Outlet<'a>, PendingPagedPublication, Option<Failed>);

// All attempts here are for one generation. Keep one verified piece in
// flight and bound concurrent creates even when many destinations need it.
async fn send<'a>(
    publisher: &Publisher<'_>,
    attempts: Vec<(&'a Outlet<'a>, PendingPagedPublication)>,
) -> Result<Vec<Sent<'a>>> {
    let mut sending = Vec::new();
    let mut results = Vec::new();
    let mut plans = HashSet::<Arc<[Piece]>>::new();
    for (outlet, attempt) in attempts {
        match ready(publisher, outlet, attempt).await? {
            Ok((ready, pieces)) => {
                // Each attempt was checked against its own anchored state.
                let pieces = if let Some(shared) = plans.get(pieces.as_slice()) {
                    shared.clone()
                } else {
                    let shared: Arc<[Piece]> = pieces.into();
                    plans.insert(shared.clone());
                    shared
                };
                sending.push(Sending {
                    outlet,
                    attempt,
                    ready,
                    remaining: pieces.len(),
                    pieces,
                    failure: None,
                });
            }
            Err(failure) => {
                record_failure(publisher, attempt, &failure).await?;
                results.push((outlet, attempt, Some(failure)));
            }
        }
    }
    drop(plans);
    while let Some(piece) = sending
        .iter()
        .filter(|at| at.failure.is_none())
        .filter_map(Sending::next_piece)
        .max_by_key(|piece| piece.sealed.hash)
        .copied()
    {
        send_piece(publisher, &mut sending, piece).await?;
    }
    for at in sending {
        let failure = match at.failure {
            Some(failure) => Some(failure),
            None => finish(publisher, at.outlet, at.attempt, at.ready).await?,
        };
        if let Some(failure) = &failure {
            record_failure(publisher, at.attempt, failure).await?;
        }
        results.push((at.outlet, at.attempt, failure));
    }
    Ok(results)
}

async fn record_failure(
    publisher: &Publisher<'_>,
    attempt: PendingPagedPublication,
    failure: &Failed,
) -> Result<()> {
    let (generation, dest) = (attempt.generation, attempt.publication.dest_id);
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
    Ok(())
}

async fn ready(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    attempt: PendingPagedPublication,
) -> Result<Result<(Ready, Vec<Piece>), Failed>> {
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
                        && credit.state_digest == base.digest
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
) -> Result<(Ready, Vec<Piece>), Failed> {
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
                credit.manifest,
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
    let mut pieces = new_pieces(next.pieces(), inherited.as_ref().map(State::pieces));
    pieces.sort_unstable_by_key(|piece| piece.sealed.hash);
    // An interrupted keep can leave synced files named in an unsynced
    // directory. Make their names durable before the destination sees them.
    sync_directory(&directory.path).map_err(Failed::Uncertain)?;
    Ok((
        Ready {
            generation: numbered,
            directory,
            head,
        },
        pieces,
    ))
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

fn open_kept(path: &Path, digest: BlobDigest) -> Result<File, Failed> {
    let opened = open_kept_file(path).map_err(|err| {
        Failed::Uncertain(anyhow!(
            "cannot read the kept publication file {}: {err}",
            escaped_path(path)
        ))
    })?;
    match opened {
        Some((file, len)) if len == digest.len => Ok(file),
        _ => Err(Failed::LostBytes),
    }
}

fn checked_bytes(
    path: &Path,
    file: &File,
    digest: BlobDigest,
    scratch: &super::Scratch,
    memory: usize,
) -> Result<Spooled, Failed> {
    let mut spool = scratch.bounded_spool(memory);
    io::copy(&mut file.take(digest.len + 1), &mut spool)
        .map_err(|err| Failed::Uncertain(anyhow!("cannot read {}: {err}", escaped_path(path))))?;
    let bytes = spool.finish();
    if bytes.digest() == digest {
        Ok(bytes)
    } else {
        Err(Failed::LostBytes)
    }
}

// Each destination must still name a regular kept file. The writer makes
// those names hard links, so one checked spool serves all of them.
fn prepare_piece(
    digest: BlobDigest,
    paths: Vec<PathBuf>,
    scratch: &super::Scratch,
) -> (Option<Spooled>, Vec<Result<(), Failed>>) {
    let mut shared = None;
    // Hold the checked inode open while comparing every other name to it.
    let mut pinned = None;
    let mut identity = None;
    let checks = paths
        .into_iter()
        .map(|path| {
            let file = open_kept(&path, digest)?;
            let meta = file
                .metadata()
                .map_err(|err| Failed::Uncertain(err.into()))?;
            let found = (meta.dev(), meta.ino());
            if identity != Some(found) {
                let bytes = checked_bytes(
                    &path,
                    &file,
                    digest,
                    scratch,
                    crate::storage::spool::SPOOL_MEMORY,
                )?;
                if shared.is_none() {
                    shared = Some(bytes);
                    identity = Some(found);
                    pinned = Some(file);
                }
            }
            Ok(())
        })
        .collect();
    drop(pinned);
    (shared, checks)
}

async fn send_piece(
    publisher: &Publisher<'_>,
    sending: &mut [Sending<'_>],
    piece: Piece,
) -> Result<()> {
    let targets: Vec<_> = sending
        .iter_mut()
        .filter(|at| at.failure.is_none() && at.next_piece() == Some(&piece))
        .collect();
    let paths = targets
        .iter()
        .map(|at| {
            piece_path(
                &at.ready.directory,
                at.attempt.generation,
                at.outlet.dest_id,
                piece,
            )
        })
        .collect();
    let scratch = publisher.scratch.clone();
    let digest = piece.sealed;
    let (bytes, checks) =
        tokio::task::spawn_blocking(move || prepare_piece(digest, paths, &scratch)).await?;
    let key = ObjectKey::CatalogPiece(digest);
    let mut targets = targets.into_iter().zip(checks);
    loop {
        let batch: Vec<_> = targets.by_ref().take(4).collect();
        if batch.is_empty() {
            break;
        }
        let sends: Vec<_> = batch
            .iter()
            .filter(|(_, check)| check.is_ok())
            .map(|(at, _)| create_piece(at.outlet.store, &key, bytes.as_ref()))
            .collect();
        let mut replies = join_all(sends).await.into_iter();
        #[cfg(test)]
        let mut stopped = None;
        for (at, check) in batch {
            at.remaining -= 1;
            let result = check.and_then(|()| replies.next().unwrap_or(Err(Failed::LostBytes)));
            match result {
                Ok(()) => {
                    #[cfg(test)]
                    if let Err(err) = testing::hit(testing::Event::Piece(at.outlet.dest_id, digest))
                    {
                        stopped.get_or_insert(err);
                    }
                }
                Err(failure) => at.failure = Some(failure),
            }
        }
        #[cfg(test)]
        if let Some(err) = stopped {
            return Err(err);
        }
    }
    Ok(())
}

async fn create_piece(
    store: &crate::storage::Store,
    key: &ObjectKey,
    bytes: Option<&Spooled>,
) -> Result<(), Failed> {
    let bytes = bytes.ok_or(Failed::LostBytes)?;
    store
        .create_spooled(key, bytes)
        .await
        .map_err(Failed::remote)
}

async fn finish(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    attempt: PendingPagedPublication,
    ready: Ready,
) -> Result<Option<Failed>> {
    let (generation, at) = (attempt.generation, attempt.publication);
    {
        let path = ready
            .directory
            .path
            .join(state::manifest_name(at.dest_id, generation));
        let scratch = publisher.scratch.clone();
        let manifest = tokio::task::spawn_blocking(move || {
            let file = open_kept(&path, at.manifest)?;
            checked_bytes(&path, &file, at.manifest, &scratch, 0)
        })
        .await?;
        let manifest = match manifest {
            Ok(manifest) => manifest,
            Err(failure) => return Ok(Some(failure)),
        };
        if let Err(err) = outlet
            .store
            .create_spooled(&ObjectKey::CatalogManifest(at.manifest), &manifest)
            .await
        {
            return Ok(Some(Failed::remote(err)));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testing::TempRoot;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn a_shared_piece_requires_each_kept_name_to_pass() -> Result<()> {
        let tmp = TempRoot::new()?;
        let first = tmp.path().join("first");
        let sibling = tmp.path().join("sibling");
        let missing = tmp.path().join("missing");
        let linked = tmp.path().join("linked");
        let changed = tmp.path().join("changed");
        let original = b"sealed pages";
        fs::write(&first, original)?;
        fs::hard_link(&first, &sibling)?;
        symlink(&first, &linked)?;
        fs::write(&changed, b"other pages!")?;
        let digest = BlobDigest::of(original);
        let (shared, checked) = prepare_piece(
            digest,
            vec![first, missing, linked, sibling, changed],
            &super::super::Scratch::new(tmp.path()),
        );
        assert_eq!(shared.map(|bytes| bytes.digest()), Some(digest));
        assert!(matches!(
            checked.as_slice(),
            [
                Ok(()),
                Err(Failed::LostBytes),
                Err(Failed::LostBytes),
                Ok(()),
                Err(Failed::LostBytes)
            ]
        ));
        Ok(())
    }
}
