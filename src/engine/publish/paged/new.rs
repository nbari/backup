//! Reserve, plan and keep a paged generation before sending it.

#[cfg(test)]
use super::testing;
use super::{Failed, head, load, new_pieces, piece_path, send, state, sync_directory};
use crate::{
    db::sqlite::{PagedPublication, PendingPagedPublication, PublicationBase},
    engine::{
        catalog_pages::{
            ManifestAt, Piece,
            head::Head,
            plan::{Frozen, Plans, SealedPlan},
            state::State,
        },
        publish::{Outlet, PublicationDir, Published, Publisher},
    },
    storage::{Generation, Namespace, spool::Scratch},
    utils::tag::CatalogKey,
};
use anyhow::{Context as _, Result};
use std::{
    collections::HashSet,
    fs::File,
    io,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use x25519_dalek::PublicKey;

pub(in crate::engine::publish) async fn publish(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
) -> Result<Published> {
    let mut outcome = Published::default();
    let Some((version, candidates)) = candidates(publisher, outlets, &mut outcome).await? else {
        return Ok(outcome);
    };
    let ids: Vec<_> = candidates
        .iter()
        .map(|candidate| candidate.target.id)
        .collect();
    let seen = outlets.iter().map(|outlet| outlet.seen).max().unwrap_or(0);
    let Some(reservation) = publisher
        .recorder
        .call(move |catalog| catalog.reserve_paged_generation(seen))
        .await?
    else {
        report_all(
            &mut outcome,
            outlets,
            &ids,
            "no generation of the catalog is left",
        );
        return Ok(outcome);
    };
    let generation = Generation::new(reservation.generation())?;
    #[cfg(test)]
    testing::hit(testing::Event::Reserved)?;
    let inputs = Inputs {
        generation,
        version,
        recipient: publisher.public_key,
        key: publisher.key.clone(),
        scratch: publisher.scratch.clone(),
        #[cfg(test)]
        hook: testing::hook(),
    };
    let stage = match snapshot(publisher).await {
        Ok(stage) => stage,
        Err(err) => {
            report_all(&mut outcome, outlets, &ids, &format!("{err:#}"));
            return Ok(outcome);
        }
    };
    #[cfg(test)]
    testing::hit(testing::Event::Snapshot(stage.path().join(STAGED_SNAPSHOT)))?;
    let (draft, directory) = match draft(publisher, stage, inputs, candidates).await? {
        Ok(draft) => draft,
        Err(err) => {
            report_all(&mut outcome, outlets, &ids, &format!("{err:#}"));
            return Ok(outcome);
        }
    };
    let attempts: Vec<_> = draft.attempts.iter().map(|at| at.pending).collect();
    let records: Vec<_> = attempts.iter().map(|at| at.publication).collect();
    let commitment = draft.commitment;
    publisher
        .recorder
        .call(move |catalog| {
            catalog.record_paged_publication(reservation, version, &commitment, &records)
        })
        .await?;
    #[cfg(test)]
    testing::hit(testing::Event::Intent)?;
    let keeping = directory.clone();
    let failed = publisher
        .recorder
        .call(move |_| Ok(draft.keep(&keeping)))
        .await?;
    #[cfg(test)]
    testing::hit(testing::Event::Kept)?;
    for attempt in attempts {
        let dest = attempt.publication.dest_id;
        let outlet = outlets
            .iter()
            .find(|outlet| outlet.dest_id == dest)
            .context("missing outlet")?;
        if let Some((_, reason)) = failed.iter().find(|(id, _)| *id == dest) {
            outcome.troubles.push((
                dest,
                format!("cannot publish the catalog at {}: {reason}", outlet.name),
            ));
            continue;
        }
        if let Some(failure) = send(publisher, outlet, attempt).await? {
            if let Some(reason) = failure.report(outlet, attempt.generation, false) {
                outcome.troubles.push((dest, reason));
            }
        } else {
            outcome.reached.push(dest);
        }
    }
    publisher.settle(Some(&directory)).await?;
    #[cfg(test)]
    testing::hit(testing::Event::Cleaned)?;
    Ok(outcome)
}

struct Target {
    id: i64,
    ident: [u8; 16],
}

struct Candidate {
    target: Target,
    baseline: Option<(PublicationBase, State)>,
}

async fn candidates(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    outcome: &mut Published,
) -> Result<Option<(u64, Vec<Candidate>)>> {
    let targets: Vec<_> = outlets
        .iter()
        .map(|outlet| Target {
            id: outlet.dest_id,
            ident: outlet.ident,
        })
        .collect();
    let config = publisher.config_dir.to_path_buf();
    let name = publisher.name.to_owned();
    let scratch = publisher.scratch.clone();
    let (version, candidates, unread) = publisher
        .recorder
        .call(move |catalog| {
            let Some(version) = catalog.latest_version()? else {
                return Ok((None, Vec::new(), Vec::new()));
            };
            let pending = catalog.pending_paged_publications()?;
            let credits = catalog.credited_publications()?;
            let directory = PublicationDir::open(&config, &name, false);
            let (mut candidates, mut unread) = (Vec::new(), Vec::new());
            for target in targets {
                if pending.iter().any(|at| at.publication.dest_id == target.id) {
                    continue;
                }
                let baseline = credits
                    .iter()
                    .find(|credit| credit.dest_id == target.id && !credit.fresh_required);
                let baseline = if let Some((credit, digest)) =
                    baseline.and_then(|credit| Some((credit, credit.state_digest?)))
                {
                    let base = PublicationBase {
                        generation: credit.generation,
                        digest,
                    };
                    match &directory {
                        Ok(Some(directory)) => match load(
                            directory,
                            &scratch,
                            target.id,
                            base.generation,
                            digest,
                            credit.catalog,
                        ) {
                            Ok(state) => Some((base, state)),
                            Err(Failed::LostState) => {
                                catalog.require_fresh_publication(target.id, None)?;
                                None
                            }
                            Err(err) => {
                                unread.push((target.id, err));
                                continue;
                            }
                        },
                        Ok(None) => {
                            catalog.require_fresh_publication(target.id, None)?;
                            None
                        }
                        Err(err) => {
                            unread.push((target.id, Failed::Uncertain(anyhow::anyhow!("{err:#}"))));
                            continue;
                        }
                    }
                } else {
                    None
                };
                candidates.push(Candidate { target, baseline });
            }
            let ids: Vec<_> = candidates
                .iter()
                .map(|candidate| candidate.target.id)
                .collect();
            let owed = catalog.owed_publication(&ids)?;
            candidates.retain(|candidate| owed.contains(&candidate.target.id));
            Ok((Some(u64::try_from(version)?), candidates, unread))
        })
        .await?;
    for (id, failed) in unread {
        if let Some(outlet) = outlets.iter().find(|outlet| outlet.dest_id == id)
            && let Failed::Uncertain(err) = failed
        {
            outcome.troubles.push((
                id,
                format!(
                    "cannot read the publication state at {}: {err:#}",
                    outlet.name
                ),
            ));
        }
    }
    Ok(version
        .filter(|_| !candidates.is_empty())
        .map(|version| (version, candidates)))
}

fn report_all(outcome: &mut Published, outlets: &[Outlet<'_>], ids: &[i64], err: &str) {
    for outlet in outlets
        .iter()
        .filter(|outlet| ids.contains(&outlet.dest_id))
    {
        outcome.troubles.push((
            outlet.dest_id,
            format!("cannot publish the catalog at {}: {err}", outlet.name),
        ));
    }
}

const STAGED_SNAPSHOT: &str = "snapshot";

async fn snapshot(publisher: &Publisher<'_>) -> Result<TempDir> {
    let scratch = publisher.scratch.clone();
    publisher
        .recorder
        .call(move |catalog| {
            let stage = tempfile::Builder::new()
                .prefix(".backup-scratch-")
                .tempdir_in(scratch.directory())?;
            catalog.paged_snapshot_into(&stage.path().join(STAGED_SNAPSHOT))?;
            Ok(stage)
        })
        .await
}

struct Inputs {
    generation: Generation,
    version: u64,
    recipient: PublicKey,
    key: std::sync::Arc<CatalogKey>,
    scratch: Scratch,
    #[cfg(test)]
    hook: testing::Hook,
}

struct Staged {
    pending: PendingPagedPublication,
    pieces: Vec<Piece>,
}

struct Draft {
    stage: TempDir,
    commitment: [u8; 32],
    attempts: Vec<Staged>,
}

async fn draft(
    publisher: &Publisher<'_>,
    stage: TempDir,
    inputs: Inputs,
    candidates: Vec<Candidate>,
) -> Result<Result<(Draft, PublicationDir)>> {
    let Some(directory) = (match publisher.make_directory().await {
        Ok(directory) => directory,
        Err(err) => return Ok(Err(err)),
    }) else {
        return Ok(Err(anyhow::anyhow!("no publication directory")));
    };
    publisher
        .recorder
        .call(move |_| Ok(Draft::plan(stage, &inputs, &candidates).map(|draft| (draft, directory))))
        .await
}

impl Draft {
    fn plan(stage: TempDir, inputs: &Inputs, targets: &[Candidate]) -> Result<Self> {
        let snapshot = stage.path().join(STAGED_SNAPSHOT);
        let namespace = Namespace::of(&inputs.recipient);
        let frozen = Frozen::hash(File::open(&snapshot)?, &inputs.scratch)?;
        #[cfg(test)]
        (inputs.hook)(testing::Event::Hashed(snapshot))?;
        let baselines: Vec<_> = targets
            .iter()
            .map(|at| at.baseline.as_ref().map(|(_, state)| state))
            .collect();
        let plans = Plans::build(
            &frozen,
            &baselines,
            &inputs.recipient,
            &namespace,
            &inputs.scratch,
            |piece, bytes| {
                bytes.write_to(&mut File::create_new(staged_piece(stage.path(), piece))?)?;
                Ok(())
            },
        )?;
        let commitment = Head::commit_image(&inputs.key, inputs.generation, &plans.image().digest);
        let attempts = targets
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                Self::finish(
                    stage.path(),
                    inputs,
                    &namespace,
                    &plans,
                    index,
                    candidate,
                    commitment,
                )
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            stage,
            commitment,
            attempts,
        })
    }

    fn finish(
        stage: &Path,
        inputs: &Inputs,
        namespace: &Namespace,
        plans: &Plans<'_>,
        index: usize,
        candidate: &Candidate,
        image_commitment: [u8; 32],
    ) -> Result<Staged> {
        let destination = candidate.target.ident;
        let dest_id = candidate.target.id;
        let generation = inputs.generation.get();
        let at = ManifestAt {
            namespace,
            destination,
            generation: inputs.generation,
        };
        let SealedPlan {
            manifest: sealed,
            state: bytes,
            pieces: closure,
        } = plans.finish(index, &inputs.recipient, at, &inputs.scratch)?;
        let manifest = sealed.digest();
        let state_digest = bytes.digest().hash;
        sealed.write_to(&mut File::create_new(
            stage.join(state::manifest_name(dest_id, generation)),
        )?)?;
        bytes.write_to(&mut File::create_new(
            stage.join(format!("{dest_id}.state")),
        )?)?;
        let baseline = candidate.baseline.as_ref().map(|(_, state)| state.pieces());
        let pieces = new_pieces(&closure, baseline);
        let base = candidate
            .baseline
            .as_ref()
            .and_then(|(base, _)| (pieces.len() != closure.len()).then_some(*base));
        let mut pending = PendingPagedPublication {
            generation,
            latest_version: inputs.version,
            image_commitment,
            publication: PagedPublication {
                dest_id,
                head: [0; 32],
                manifest,
                state_digest,
                base,
            },
        };
        pending.publication.head =
            *blake3::hash(&head(pending, destination)?.encode(&inputs.key)?).as_bytes();
        Ok(Staged { pending, pieces })
    }

    fn keep(&self, directory: &PublicationDir) -> Vec<(i64, String)> {
        let mut shared = HashSet::new();
        self.attempts
            .iter()
            .filter_map(|attempt| {
                self.keep_attempt(directory, attempt, &mut shared)
                    .err()
                    .map(|err| (attempt.pending.publication.dest_id, format!("{err:#}")))
            })
            .collect()
    }

    fn keep_attempt(
        &self,
        directory: &PublicationDir,
        attempt: &Staged,
        shared: &mut HashSet<crate::utils::hash::BlobDigest>,
    ) -> Result<()> {
        let (generation, dest) = (
            attempt.pending.generation,
            attempt.pending.publication.dest_id,
        );
        let stage = self.stage.path();
        for &piece in &attempt.pieces {
            let common = piece_path(directory, generation, 0, piece);
            if !shared.contains(&piece.sealed) {
                copy(directory, &common, &staged_piece(stage, piece))?;
                shared.insert(piece.sealed);
            }
            let own = piece_path(directory, generation, dest, piece);
            std::fs::hard_link(&common, &own).with_context(|| {
                format!("cannot keep {}", crate::utils::format::escaped_path(&own))
            })?;
        }
        let manifest = state::manifest_name(dest, generation);
        copy(
            directory,
            &directory.path.join(&manifest),
            &stage.join(manifest),
        )?;
        copy(
            directory,
            &state::state_path(directory, dest, generation),
            &stage.join(format!("{dest}.state")),
        )?;
        sync_directory(&directory.path)
    }
}

fn staged_piece(stage: &Path, piece: Piece) -> PathBuf {
    stage.join(hex::encode(piece.sealed.hash))
}

fn copy(directory: &PublicationDir, to: &Path, from: &Path) -> Result<()> {
    // Ready names only refer to files that were synced in full.
    let install = || -> Result<()> {
        let mut temp = tempfile::Builder::new()
            .prefix(state::KEEP_TEMP_PREFIX)
            .tempfile_in(&directory.path)?;
        io::copy(&mut File::open(from)?, &mut temp)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(to).map_err(|err| err.error)?;
        Ok(())
    };
    install().with_context(|| format!("cannot keep {}", crate::utils::format::escaped_path(to)))
}
