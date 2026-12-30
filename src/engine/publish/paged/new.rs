//! Reserve, plan and keep a paged generation before sending it.

#[cfg(test)]
use super::testing;
use super::{head, load, piece_path, send, state, sync_directory};
use crate::{
    db::sqlite::{PagedPublication, PendingPagedPublication, PublicationBase},
    engine::{
        catalog_pages::{
            ManifestAt, Piece,
            head::Head,
            plan::{Frozen, Plans, SealedPlan},
            send_list::PieceList,
            slot::Slot,
            state::State,
            work::Work,
        },
        publish::{Outlet, PublicationDir, Published, Publisher},
        scratch::{ScratchDirectory, close_work, scratch},
    },
    storage::{
        Generation, Namespace,
        spool::{Scratch, Spooled},
    },
    utils::{format::escaped_path, tag::CatalogKey},
};
use anyhow::{Context as _, Result};
use rusqlite::Connection;
use std::{
    collections::HashMap,
    fs::{self, File},
    io,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::TempDir;
use x25519_dalek::PublicKey;

pub(crate) async fn publish(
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
    let (recipients, slots) = publisher.sealed_to().await?;
    let inputs = Inputs {
        generation,
        version,
        namespace: Namespace::of(&publisher.public_key),
        recipients,
        slots,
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
    testing::hit(testing::Event::Snapshot(stage.0.path()))?;
    let (draft, directory) = match draft(publisher, stage, inputs, candidates).await? {
        Ok(draft) => draft,
        Err(err) => {
            report_all(&mut outcome, outlets, &ids, &format!("{err:#}"));
            return Ok(outcome);
        }
    };
    for (dest, reason) in &draft.troubles {
        report_all(&mut outcome, outlets, &[*dest], reason);
    }
    let attempts: Vec<_> = draft.attempts.iter().map(|at| at.pending).collect();
    if attempts.is_empty() {
        return Ok(outcome);
    }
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
    #[cfg(test)]
    let keep_hook = {
        let hook = testing::hook();
        move |dest| hook(testing::Event::KeepingAttempt(dest))
    };
    #[cfg(not(test))]
    let keep_hook = |_| Ok(());
    let failed = publisher
        .recorder
        .call(move |_| draft.keep(&keeping, keep_hook))
        .await?;
    #[cfg(test)]
    testing::hit(testing::Event::Kept)?;
    send_attempts(publisher, outlets, attempts, &failed, &mut outcome).await?;
    publisher.settle(Some(&directory), outlets).await?;
    #[cfg(test)]
    testing::hit(testing::Event::Cleaned)?;
    Ok(outcome)
}

async fn send_attempts(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    attempts: Vec<PendingPagedPublication>,
    failed: &super::Troubles,
    outcome: &mut Published,
) -> Result<()> {
    let mut group = Vec::new();
    for attempt in attempts {
        let dest = attempt.publication.dest_id;
        let outlet = outlets
            .iter()
            .find(|outlet| outlet.dest_id == dest)
            .context("missing outlet")?;
        if let Some((_, reason)) = failed.iter().find(|(id, _)| *id == dest) {
            outcome.troubles.push((
                dest,
                format!(
                    "cannot publish the catalog at {}: {reason}",
                    crate::utils::format::escaped_text(outlet.name)
                ),
            ));
        } else {
            group.push((outlet, attempt));
        }
    }
    for (outlet, attempt, failure) in send(publisher, group).await? {
        if let Some(failure) = failure {
            if let Some(reason) = failure.report(outlet, attempt.generation, false) {
                outcome.troubles.push((outlet.dest_id, reason));
            }
        } else {
            outcome.reached.push(outlet.dest_id);
        }
    }
    Ok(())
}

struct Target {
    id: i64,
    ident: [u8; 16],
}

struct Candidate {
    target: Target,
    baseline: Option<(PublicationBase, Arc<State>)>,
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
            let mut states = HashMap::new();
            for target in targets {
                if pending.iter().any(|at| at.publication.dest_id == target.id) {
                    continue;
                }
                let baseline = credits
                    .iter()
                    .find(|credit| credit.dest_id == target.id && !credit.fresh_required);
                let baseline = if let Some(credit) = baseline {
                    let base = PublicationBase {
                        generation: credit.generation,
                        digest: credit.state_digest,
                    };
                    match &directory {
                        Ok(Some(directory)) => match load(
                            directory,
                            &scratch,
                            target.id,
                            base.generation,
                            base.digest,
                            credit.manifest,
                        ) {
                            Ok(Some(state)) => Some((
                                base,
                                Arc::clone(
                                    states
                                        .entry(state.map_digest())
                                        .or_insert_with(|| Arc::new(state)),
                                ),
                            )),
                            Ok(None) => {
                                catalog.require_fresh_publication(target.id)?;
                                None
                            }
                            Err(err) => {
                                unread.push((target.id, err));
                                continue;
                            }
                        },
                        Ok(None) => {
                            catalog.require_fresh_publication(target.id)?;
                            None
                        }
                        Err(err) => {
                            unread.push((target.id, anyhow::anyhow!("{err:#}")));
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
    report_unread(outcome, outlets, unread);
    Ok(version
        .filter(|_| !candidates.is_empty())
        .map(|version| (version, candidates)))
}

fn report_unread(
    outcome: &mut Published,
    outlets: &[Outlet<'_>],
    unread: Vec<(i64, anyhow::Error)>,
) {
    for (id, err) in unread {
        if let Some(outlet) = outlets.iter().find(|outlet| outlet.dest_id == id) {
            outcome.troubles.push((
                id,
                format!(
                    "cannot read the publication state at {}: {err:#}",
                    crate::utils::format::escaped_text(outlet.name)
                ),
            ));
        }
    }
}

fn report_all(outcome: &mut Published, outlets: &[Outlet<'_>], ids: &[i64], err: &str) {
    for outlet in outlets
        .iter()
        .filter(|outlet| ids.contains(&outlet.dest_id))
    {
        outcome.troubles.push((
            outlet.dest_id,
            format!(
                "cannot publish the catalog at {}: {err}",
                crate::utils::format::escaped_text(outlet.name)
            ),
        ));
    }
}

const STAGED_SNAPSHOT: &str = "snapshot";

struct Snapshot(ScratchDirectory);

impl Snapshot {
    fn path(&self) -> PathBuf {
        self.0.path().join(STAGED_SNAPSHOT)
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if let Some(warning) = close_work(&self.0) {
            tracing::warn!("{warning}");
        }
    }
}

async fn snapshot(publisher: &Publisher<'_>) -> Result<(Snapshot, File)> {
    let base = publisher.scratch.directory().to_path_buf();
    publisher
        .recorder
        .call(move |catalog| {
            catalog.check_publication_locations()?;
            let (directory, _) = scratch(&base)?;
            let mut stage = Snapshot(directory);
            stage
                .0
                .create_database_file(STAGED_SNAPSHOT)
                .map_err(|err| crate::db::space::temporary(err, &base))?;
            catalog
                .paged_snapshot_into(&stage.path())
                .map_err(|err| crate::db::space::temporary(err, &base))?;
            let file = stage.0.database_file()?;
            Ok((stage, file))
        })
        .await
}

/// What a draft is sealed with. The namespace comes from the backup's
/// identity; the catalog objects are wrapped to each of `recipients` (the
/// active ones, the founding one first), and its heads carry `slots`.
struct Inputs {
    generation: Generation,
    version: u64,
    namespace: Namespace,
    recipients: Vec<PublicKey>,
    slots: Vec<Slot>,
    key: std::sync::Arc<CatalogKey>,
    scratch: Scratch,
    #[cfg(test)]
    hook: testing::Hook,
}

struct Staged {
    pending: PendingPagedPublication,
    pieces: Arc<PieceList>,
}

struct Draft {
    stage: TempDir,
    _snapshot: Snapshot,
    commitment: [u8; 32],
    attempts: Vec<Staged>,
    troubles: super::Troubles,
}

async fn draft(
    publisher: &Publisher<'_>,
    snapshot: (Snapshot, File),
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
        .call(move |_| {
            Ok(Draft::plan(snapshot, &inputs, &candidates)
                .map_err(|err| crate::db::space::publication_plan(err, inputs.scratch.directory()))
                .map(|draft| (draft, directory)))
        })
        .await
}

impl Draft {
    fn plan(
        (snapshot, file): (Snapshot, File),
        inputs: &Inputs,
        targets: &[Candidate],
    ) -> Result<Self> {
        let frozen = Frozen::hash(file, &inputs.scratch)?;
        #[cfg(test)]
        (inputs.hook)(testing::Event::Hashed(snapshot.path()))?;
        let stage = tempfile::tempdir_in(snapshot.0.path())?;
        let baselines: Vec<_> = targets
            .iter()
            .map(|at| at.baseline.as_ref().map(|(_, state)| state.as_ref()))
            .collect();
        let plans = Plans::build(
            &frozen,
            &baselines,
            &inputs.recipients,
            &inputs.namespace,
            &inputs.scratch,
            |piece, bytes| Ok(stage_bytes(&staged_piece(stage.path(), piece), bytes)?),
        )?;
        let commitment = Head::commit_image(&inputs.key, inputs.generation, &plans.image().digest);
        let (mut attempts, mut troubles) = (Vec::new(), Vec::new());
        let mut pieces = HashMap::new();
        for (index, candidate) in targets.iter().enumerate() {
            let by_plan = pieces.entry(plans.plan_for(index)?).or_default();
            match Self::finish(
                stage.path(),
                inputs,
                &inputs.namespace,
                (&plans, index),
                candidate,
                commitment,
                by_plan,
            ) {
                Ok(attempt) => attempts.push(attempt),
                Err(err) => {
                    let err = crate::db::space::publication_plan(err, inputs.scratch.directory());
                    troubles.push((candidate.target.id, format!("{err:#}")));
                }
            }
        }
        Ok(Self {
            stage,
            _snapshot: snapshot,
            commitment,
            attempts,
            troubles,
        })
    }

    fn finish(
        stage: &Path,
        inputs: &Inputs,
        namespace: &Namespace,
        (plans, index): (&Plans<'_>, usize),
        candidate: &Candidate,
        image_commitment: [u8; 32],
        by_plan: &mut Option<Arc<PieceList>>,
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
        } = plans.finish(index, &inputs.recipients, at, &inputs.scratch)?;
        let manifest = sealed.digest();
        let state_digest = bytes.digest().hash;
        stage_bytes(
            &stage.join(state::manifest_name(dest_id, generation)),
            &sealed,
        )?;
        stage_bytes(&stage.join(format!("{dest_id}.state")), &bytes)?;
        let pieces = if let Some(pieces) = by_plan {
            Arc::clone(pieces)
        } else {
            let inherited = candidate
                .baseline
                .iter()
                .flat_map(|(_, state)| state.pieces());
            let pieces = Arc::new(PieceList::difference(
                closure.pieces(),
                inherited,
                &inputs.scratch,
            )?);
            *by_plan = Some(Arc::clone(&pieces));
            pieces
        };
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
        let head = head(pending, destination)?.encode(&inputs.key, &inputs.slots)?;
        pending.publication.head = *blake3::hash(&head).as_bytes();
        stage_bytes(
            &stage.join(state::head_name(dest_id, generation)),
            &Spooled::of(head),
        )?;
        Ok(Staged { pending, pieces })
    }

    fn keep(
        &self,
        directory: &PublicationDir,
        before_attempt: impl Fn(i64) -> Result<()>,
    ) -> Result<super::Troubles> {
        let temporary = |err| crate::db::space::temporary(err, self.stage.path());
        let mut shared = Work::new(
            self.stage.path(),
            "CREATE TABLE Installed (hash BLOB PRIMARY KEY) WITHOUT ROWID;",
        )
        .map_err(temporary)?;
        let shared = shared
            .db
            .transaction()
            .map_err(|err| temporary(err.into()))?;
        let mut troubles = Vec::new();
        for attempt in &self.attempts {
            let dest = attempt.pending.publication.dest_id;
            before_attempt(dest)?;
            if let Err(err) = self.keep_attempt(directory, attempt, &shared) {
                let config = directory.path.parent().unwrap_or(&directory.path);
                let err = crate::db::space::configuration(err, config);
                troubles.push((dest, format!("{err:#}")));
            }
        }
        shared.commit().map_err(|err| temporary(err.into()))?;
        Ok(troubles)
    }

    fn keep_attempt(
        &self,
        directory: &PublicationDir,
        attempt: &Staged,
        shared: &Connection,
    ) -> Result<()> {
        let (generation, dest) = (
            attempt.pending.generation,
            attempt.pending.publication.dest_id,
        );
        let stage = self.stage.path();
        let temporary = |err: rusqlite::Error| crate::db::space::temporary(err.into(), stage);
        for piece in attempt.pieces.pieces() {
            let piece = piece?;
            let common = directory.path.join(state::shared_piece_name(
                generation,
                &hex::encode(piece.sealed.hash),
            ));
            let installed: bool = shared
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM Installed WHERE hash = ?1)")
                .and_then(|mut stmt| stmt.query_row([piece.sealed.hash], |row| row.get(0)))
                .map_err(temporary)?;
            if !installed {
                move_kept(&staged_piece(stage, piece), &common)?;
                shared
                    .prepare_cached("INSERT INTO Installed VALUES (?1)")
                    .and_then(|mut stmt| stmt.execute([piece.sealed.hash]))
                    .map_err(temporary)?;
            }
            let own = piece_path(directory, generation, dest, piece);
            keep_link(&common, &own, |from, to| fs::hard_link(from, to))
                .with_context(|| format!("cannot keep {}", escaped_path(&own)))?;
        }
        for name in [
            state::manifest_name(dest, generation),
            state::head_name(dest, generation),
        ] {
            move_kept(&stage.join(&name), &directory.path.join(name))?;
        }
        move_kept(
            &stage.join(format!("{dest}.state")),
            &state::state_path(directory, dest, generation),
        )?;
        sync_directory(&directory.path)
    }
}

fn staged_piece(stage: &Path, piece: Piece) -> PathBuf {
    stage.join(hex::encode(piece.sealed.hash))
}

fn move_kept(from: &Path, to: &Path) -> Result<()> {
    File::options()
        .write(true)
        .open(from)
        .and_then(|file| file.sync_all())
        .map_err(|err| crate::db::space::temporary(err.into(), from.parent().unwrap_or(from)))?;
    install(from, to, |from, to| fs::rename(from, to))
        .with_context(|| format!("cannot keep {}", escaped_path(to)))
}

fn install(
    from: &Path,
    to: &Path,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    // The private publication directory is changed under the backup lock.
    match fs::symlink_metadata(to) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    match rename(from, to) {
        Err(err) if err.raw_os_error() == Some(libc::EXDEV) => copy_synced(from, to),
        result => result,
    }
}

fn keep_link(
    from: &Path,
    to: &Path,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    match link(from, to) {
        Err(err)
            if err.raw_os_error().is_some_and(|code| {
                code == libc::EPERM
                    || code == libc::EOPNOTSUPP
                    || code == libc::ENOTSUP
                    || code == libc::EXDEV
            }) =>
        {
            copy_synced(from, to)
        }
        result => result,
    }
}

/// Copies `from` to `to` through a temporary name, so that `to` names only
/// a whole, synced copy: a stop leaves the temporary name, which the sweep
/// removes, and never a file at `to` that is short or not yet durable.
fn copy_synced(from: &Path, to: &Path) -> io::Result<()> {
    let temporary = state::copying(to)?;
    let mut source = File::open(from)?;
    let mut copy = create_kept(&temporary)?;
    let result = io::copy(&mut source, &mut copy)
        .and_then(|_| copy.sync_all())
        .and_then(|()| {
            drop(copy);
            // The private publication directory is changed under the backup
            // lock, so nothing else can take `to` in between.
            match fs::symlink_metadata(to) {
                Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => fs::rename(&temporary, to),
                Err(err) => Err(err),
            }
        });
    if result.is_err()
        && let Err(err) = super::super::remove_file(&temporary)
    {
        tracing::warn!("{err:#}");
    }
    result
}

fn create_kept(to: &Path) -> io::Result<File> {
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
}

fn stage_bytes(path: &Path, bytes: &Spooled) -> io::Result<()> {
    bytes.write_to(&mut create_kept(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn paged_publication_shares_one_new_piece_list_per_plan() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (directory, scratch) = scratch(dir.path())?;
        let mut snapshot = Snapshot(directory);
        snapshot.0.create_database_file(STAGED_SNAPSHOT)?;
        let file = snapshot.0.database_file()?;
        file.set_len(u64::from(crate::engine::catalog_pages::PAGE_SIZE))?;
        let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([3; 32]));
        let inputs = Inputs {
            generation: Generation::new(1)?,
            version: 1,
            namespace: Namespace::of(&recipient),
            recipients: vec![recipient],
            slots: Vec::new(),
            key: Arc::new(CatalogKey::from(zeroize::Zeroizing::new([4; 32]))),
            scratch,
            hook: testing::hook(),
        };
        let candidates = [1_u8, 2].map(|id| Candidate {
            target: Target {
                id: i64::from(id),
                ident: [id; 16],
            },
            baseline: None,
        });
        let draft = Draft::plan((snapshot, file), &inputs, &candidates)?;
        assert_eq!(draft.troubles, [] as [(i64, String); 0]);
        let [a, b] = draft.attempts.as_slice() else {
            anyhow::bail!("expected two drafts");
        };
        assert_eq!(a.pieces.len(), 1);
        assert!(Arc::ptr_eq(&a.pieces, &b.pieces));
        assert_ne!(
            a.pending.publication.manifest,
            b.pending.publication.manifest
        );
        Ok(())
    }

    #[test]
    fn paged_publication_keep_copies_when_links_are_unavailable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let shared = dir
            .path()
            .join(state::shared_piece_name(1, &"a".repeat(64)));
        let own = dir.path().join(state::piece_name(1, 0, &"a".repeat(64)));
        assert_ne!(shared, own);
        fs::write(&shared, b"sealed piece")?;
        for errno in [libc::EPERM, libc::EOPNOTSUPP, libc::EXDEV] {
            keep_link(&shared, &own, |_, _| {
                Err(io::Error::from_raw_os_error(errno))
            })?;
            assert_eq!(fs::read(&own)?, b"sealed piece");
            assert_ne!(fs::metadata(&shared)?.ino(), fs::metadata(&own)?.ino());
            assert!(!state::copying(&own)?.exists());
            assert_eq!(
                keep_link(&shared, &own, |_, _| Err(io::Error::from_raw_os_error(
                    errno
                )))
                .err()
                .context("must refuse an occupied name")?
                .kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(fs::read(&own)?, b"sealed piece");
            assert!(!state::copying(&own)?.exists());
            fs::remove_file(&own)?;
        }
        Ok(())
    }

    #[test]
    fn paged_publication_moves_staged_bytes_or_copies_across_devices() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let staged = dir.path().join("staged");
        let kept = dir.path().join("kept");
        fs::write(&staged, b"sealed piece")?;
        let inode = fs::metadata(&staged)?.ino();
        move_kept(&staged, &kept)?;
        assert!(!staged.exists());
        assert_eq!(fs::metadata(&kept)?.ino(), inode);
        fs::write(&staged, b"other bytes")?;
        assert!(move_kept(&staged, &kept).is_err());
        assert_eq!(fs::read(&kept)?, b"sealed piece");
        fs::remove_file(&kept)?;
        install(&staged, &kept, |_, _| {
            Err(io::Error::from_raw_os_error(libc::EXDEV))
        })?;
        assert_eq!(fs::read(&kept)?, b"other bytes");
        assert_ne!(fs::metadata(&kept)?.ino(), fs::metadata(&staged)?.ino());
        Ok(())
    }
}
