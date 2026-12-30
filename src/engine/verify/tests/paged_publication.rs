use super::*;
use crate::{
    db::sqlite::PendingPagedPublication,
    engine::{
        catalog_pages::PAGE_SIZE,
        publish::{
            paged_testing::{Event, with_hook},
            publication_dir,
        },
        testing::namespace_dir,
    },
};
use std::{
    collections::BTreeMap,
    os::unix::fs::FileExt as _,
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

mod dependencies;

fn pad(fx: &Fixture) -> Result<()> {
    pad_catalog(&fx.cfg)
}

fn pad_catalog(cfg: &Path) -> Result<()> {
    let _lock = CatalogLock::try_acquire(cfg, "t")?;
    let db = rusqlite::Connection::open(cfg.join("t.db"))?;
    db.execute_batch(
        "CREATE TABLE Padding (bytes BLOB); INSERT INTO Padding VALUES (zeroblob(5242880));",
    )?;
    Ok(())
}

async fn repair(fx: &Fixture) -> Result<VerifyReport> {
    repair_command(fx).await
}

async fn repair_command(fx: &Fixture) -> Result<VerifyReport> {
    verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await
}

#[derive(Clone, Copy, Debug)]
enum StopAt {
    Reservation,
    Snapshot,
    Intent,
    PartialKeep,
    Kept,
    FirstPiece,
    SecondPiece,
    Manifest,
    Head,
    Acknowledgment,
    SiblingPiece,
    Cleanup,
}

impl StopAt {
    fn matches(self, event: &Event, pieces: &AtomicUsize, [first, second]: [i64; 2]) -> bool {
        match (self, event) {
            (Self::Reservation, Event::Reserved)
            | (Self::Snapshot, Event::Snapshot(_))
            | (Self::Intent, Event::Intent)
            | (Self::Kept, Event::Kept)
            | (Self::Cleanup, Event::Cleaned) => true,
            (Self::PartialKeep, Event::KeepingAttempt(dest))
            | (Self::SiblingPiece, Event::Piece(dest, _)) => *dest == second,
            (Self::FirstPiece | Self::SecondPiece, Event::Piece(dest, _)) if *dest == first => {
                let piece = pieces.fetch_add(1, Ordering::Relaxed);
                matches!(
                    (self, piece),
                    (Self::FirstPiece, 0) | (Self::SecondPiece, 1)
                )
            }
            // Leave the sibling pending while the first reaches its checkpoint.
            (Self::Manifest | Self::Head | Self::Acknowledgment, Event::Manifest(dest))
                if *dest == second =>
            {
                true
            }
            (Self::Manifest, Event::Manifest(dest))
            | (Self::Head, Event::Head(dest))
            | (Self::Acknowledgment, Event::Acknowledged(dest)) => *dest == first,
            _ => false,
        }
    }

    fn boundary(self) -> ([usize; 3], [i64; 3], usize) {
        match self {
            Self::Reservation | Self::Snapshot => ([0, 0, 0], [1, 1, 2], 0),
            Self::Intent | Self::PartialKeep | Self::Kept => ([0, 0, 0], [1, 1, 2], 2),
            Self::FirstPiece | Self::SiblingPiece => ([1, 1, 0], [1, 1, 2], 2),
            Self::SecondPiece => ([2, 2, 0], [1, 1, 2], 2),
            Self::Manifest => ([3, 3, 0], [1, 1, 2], 2),
            Self::Head => ([4, 3, 0], [1, 1, 2], 2),
            Self::Acknowledgment => ([4, 3, 0], [3, 1, 2], 1),
            Self::Cleanup => ([4, 4, 0], [3, 3, 2], 0),
        }
    }

    fn final_generations(self) -> [i64; 3] {
        match self {
            Self::Reservation | Self::Snapshot | Self::Intent => [4, 4, 2],
            Self::PartialKeep => [3, 4, 2],
            _ => [3, 3, 2],
        }
    }
}

#[tokio::test]
async fn paged_publication_restarts_at_each_durable_boundary() -> Result<()> {
    for stop in [
        StopAt::Reservation,
        StopAt::Snapshot,
        StopAt::Intent,
        StopAt::PartialKeep,
        StopAt::Kept,
        StopAt::FirstPiece,
        StopAt::SecondPiece,
        StopAt::Manifest,
        StopAt::Head,
        StopAt::Acknowledgment,
        StopAt::SiblingPiece,
        StopAt::Cleanup,
    ] {
        restart_at(stop)
            .await
            .with_context(|| format!("stop after {stop:?}"))?;
    }
    Ok(())
}

async fn restart_at(stop: StopAt) -> Result<()> {
    let fx = setup(3).await?;
    let [first, second, current] = fx.dests.as_slice() else {
        anyhow::bail!("expected three destinations");
    };
    pad(&fx)?;
    let away = [first.with_extension("away"), second.with_extension("away")];
    for (disk, away) in [first, second].into_iter().zip(&away) {
        fs::rename(disk, away)?;
    }
    run_again(&fx).await?;
    for (disk, away) in [first, second].into_iter().zip(&away) {
        fs::rename(away, disk)?;
    }

    let catalog = fx.catalog()?;
    let [a, b, c] = catalog
        .destinations()?
        .try_into()
        .map_err(|_| anyhow!("three ids"))?;
    let ids = [a.id, b.id, c.id];
    let namespaces = [
        namespace_dir(first)?,
        namespace_dir(second)?,
        namespace_dir(current)?,
    ];
    let before = objects_at(&namespaces)?;
    assert_eq!(acked(&fx)?, [1, 1, 2]);
    assert_eq!(catalog.owed_publication(&ids)?, [a.id, b.id]);

    let written = Arc::new(Mutex::new(Vec::new()));
    stop_publication(&fx, stop, [a.id, b.id], &namespaces, Arc::clone(&written)).await?;
    let (counts, credits, pending_count) = stop.boundary();
    let mut expected = before.clone();
    let mut actual_counts = [0; 3];
    for (idx, path, bytes) in written
        .lock()
        .map_err(|_| anyhow!("writes lock"))?
        .drain(..)
    {
        *actual_counts.get_mut(idx).context("missing count")? += 1;
        assert!(
            expected
                .get_mut(idx)
                .context("missing destination")?
                .insert(path, bytes)
                .is_none()
        );
    }
    assert_eq!(actual_counts, counts);
    assert_eq!(objects_at(&namespaces)?, expected);
    assert_eq!(catalog.latest_version()?, Some(2));
    assert_eq!(acked(&fx)?, credits);
    assert_eq!(sealed(&fx)?, credits.map(|credit| credit >= 2));
    assert_eq!(allocated_generation(&fx)?, 3);
    assert_eq!(catalog.owed_publication(&[c.id])?, [] as [i64; 0]);
    let pending = catalog.pending_paged_publications()?;
    assert_eq!(pending.len(), pending_count);
    if let [one, two] = pending.as_slice() {
        check_kept_pieces(&fx, stop, [*one, *two])?;
    }
    let kept = kept_objects(&fx, &pending)?;
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, stop.final_generations());
    assert_eq!(sealed(&fx)?, [true; 3]);
    assert_eq!(
        allocated_generation(&fx)?,
        if stop.final_generations().contains(&4) {
            4
        } else {
            3
        }
    );
    assert_eq!(catalog.owed_publication(&ids)?, [] as [i64; 0]);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(catalog.latest_version()?, Some(2));
    for (path, bytes) in kept.into_iter().chain(expected.into_iter().flatten()) {
        assert_eq!(fs::read(path)?, bytes);
    }
    assert_eq!(
        &remote_files(current)?,
        before.last().context("missing current sibling")?
    );
    for at in pending {
        let id = at.publication.dest_id;
        assert_eq!(
            catalog.head_evidence(id, 3)?.ours,
            Some(at.publication.head)
        );
        assert_eq!(piece_files(&fx.cfg, at)?, [] as [PathBuf; 0]);
    }
    assert_eq!(fs::read_dir(publication_dir(&fx.cfg, "t"))?.count(), 6);
    Ok(())
}

type Objects = BTreeMap<PathBuf, Vec<u8>>;
type Writes = Arc<Mutex<Vec<(usize, PathBuf, Vec<u8>)>>>;

fn remote_files(destination: &Path) -> Result<Objects> {
    files_below(&namespace_dir(destination)?)
}

fn objects_at([a, b, c]: &[PathBuf; 3]) -> Result<[Objects; 3]> {
    Ok([files_below(a)?, files_below(b)?, files_below(c)?])
}

fn files_below(dir: &Path) -> Result<Objects> {
    let mut objects = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            objects.append(&mut files_below(&path)?);
        } else {
            objects.insert(path.clone(), fs::read(path)?);
        }
    }
    Ok(objects)
}

async fn stop_publication(
    fx: &Fixture,
    stop: StopAt,
    ids: [i64; 2],
    namespaces: &[PathBuf; 3],
    written: Writes,
) -> Result<()> {
    let config = fx.cfg.clone();
    let namespaces = namespaces.clone();
    let count = AtomicUsize::new(0);
    let err = with_hook(
        move |event| {
            record_write(&event, ids, &namespaces, &config, &written)?;
            anyhow::ensure!(!stop.matches(&event, &count, ids), "stopped publication");
            Ok(())
        },
        repair_command(fx),
    )
    .await
    .err()
    .context("publication did not stop")?;
    assert!(
        format!("{err:#}").contains("stopped publication"),
        "{err:#}"
    );
    Ok(())
}

fn record_write(
    event: &Event,
    ids: [i64; 2],
    namespaces: &[PathBuf; 3],
    config: &Path,
    written: &Writes,
) -> Result<()> {
    let id = match event {
        Event::Piece(id, _) | Event::Manifest(id) | Event::Head(id) => *id,
        _ => return Ok(()),
    };
    let idx = ids
        .iter()
        .position(|&dest| dest == id)
        .context("unexpected destination")?;
    let namespace = namespaces.get(idx).context("missing namespace")?;
    let directory = publication_dir(config, "t");
    let (path, bytes) = if let Event::Piece(_, digest) = event {
        let hash = hex::encode(digest.hash);
        (
            remote_object(namespace, "catalog-pieces", &hash)?,
            fs::read(directory.join(format!("3.{id}.{hash}.piece")))?,
        )
    } else {
        let catalog = SqliteCatalog::open_to_read(&config.join("t.db"))?;
        let at = catalog
            .pending_paged_publications()?
            .into_iter()
            .find(|at| at.publication.dest_id == id)
            .context("no pending publication")?;
        if matches!(event, Event::Manifest(_)) {
            (
                remote_object(
                    namespace,
                    "catalog-manifests",
                    &hex::encode(at.publication.manifest.hash),
                )?,
                fs::read(directory.join(format!("3.{id}.manifest")))?,
            )
        } else {
            let head = namespace.join("heads/3");
            let bytes = fs::read(&head)?;
            assert_eq!(blake3::hash(&bytes).as_bytes(), &at.publication.head);
            (head, bytes)
        }
    };
    written
        .lock()
        .map_err(|_| anyhow!("writes lock"))?
        .push((idx, path, bytes));
    Ok(())
}

fn check_kept_pieces(
    fx: &Fixture,
    stop: StopAt,
    [a, b]: [PendingPagedPublication; 2],
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let first = piece_files(&fx.cfg, a)?;
    let second = piece_files(&fx.cfg, b)?;
    match stop {
        StopAt::Intent => assert!(first.is_empty() && second.is_empty()),
        StopAt::PartialKeep => {
            assert_eq!(first.len(), 2);
            assert_eq!(second, [] as [PathBuf; 0]);
        }
        _ => {
            assert_eq!(first.len(), 2);
            assert_eq!(second.len(), 2);
            assert_eq!(
                fs::metadata(first.first().context("first piece")?)?.ino(),
                fs::metadata(second.first().context("shared piece")?)?.ino()
            );
        }
    }
    Ok(())
}

fn piece_files(config: &Path, attempt: PendingPagedPublication) -> Result<Vec<PathBuf>> {
    let prefix = format!("{}.{}.", attempt.generation, attempt.publication.dest_id);
    let mut paths = Vec::new();
    for file in fs::read_dir(publication_dir(config, "t"))? {
        let file = file?;
        if file.file_name().to_str().is_some_and(|name| {
            name.starts_with(&prefix)
                && Path::new(name).extension() == Some(std::ffi::OsStr::new("piece"))
        }) {
            paths.push(file.path());
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

fn remote_object(namespace: &Path, kind: &str, hash: &str) -> Result<PathBuf> {
    Ok(namespace
        .join(kind)
        .join(hash.get(..2).context("missing shard")?)
        .join(hash))
}

async fn inherited_piece_at(fx: &Fixture) -> Result<(PathBuf, u64, i64)> {
    let credit = fx
        .catalog()?
        .credited_publications()?
        .into_iter()
        .next()
        .context("no credited publication")?;
    let scratch = Scratch::new(&fx.cfg);
    let Evidence::Valid(closure) =
        crate::engine::publish::credited_closure((&fx.cfg, "t"), &scratch, credit).await
    else {
        anyhow::bail!("no checked baseline")
    };
    let piece = closure.pieces().next().context("no baseline piece")??;
    let namespace = namespace_dir(fx.dests.first().context("no destination")?)?;
    Ok((
        remote_object(
            &namespace,
            "catalog-pieces",
            &hex::encode(piece.sealed.hash),
        )?,
        credit.generation,
        credit.dest_id,
    ))
}

/// Make the piece at `path` another object than the one on record.
fn lose_piece(path: &Path, how: &str) -> Result<()> {
    match how {
        "removed" => fs::remove_file(path)?,
        "short" => fs::OpenOptions::new().write(true).open(path)?.set_len(3)?,
        _ => fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .write_all_at(b"bad", 0)?,
    }
    Ok(())
}

#[tokio::test]
async fn a_prune_publication_proves_its_inherited_pieces_or_starts_afresh() -> Result<()> {
    for how in ["same length", "short", "removed"] {
        for stopped in [false, true] {
            let fx = setup(1).await?;
            pad(&fx)?;
            run_again(&fx).await?;
            let (piece, baseline, dest) = inherited_piece_at(&fx).await?;
            let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
            db.execute(
                "UPDATE DestinationAttempts SET prune_barrier_gen = ?1 WHERE dest_id = ?2",
                rusqlite::params![i64::try_from(baseline + 1)?, dest],
            )?;
            // The head of the attempt that inherits the piece is never sent.
            let unproved = Arc::new(AtomicU64::new(0));
            if stopped {
                let pending = stop_after_keep(&fx).await?;
                let at = pending
                    .iter()
                    .find(|at| at.publication.base.is_some())
                    .context("no attempt inherits")?;
                assert!(fx.catalog()?.pending_prune_proof(dest, at.generation)?);
                unproved.store(at.generation, Ordering::Relaxed);
                lose_piece(&piece, how)?;
                let _ = run_again(&fx).await;
            } else {
                let (damaged, seen) = (piece.clone(), unproved.clone());
                let cfg = fx.cfg.clone();
                let _ = with_hook(
                    move |event| {
                        if event == Event::Manifest(dest) && seen.load(Ordering::Relaxed) == 0 {
                            let pending = SqliteCatalog::open_to_read(&cfg.join("t.db"))?
                                .pending_paged_publications()?;
                            let at = pending.first().context("no pending attempt")?;
                            seen.store(at.generation, Ordering::Relaxed);
                            lose_piece(&damaged, how)?;
                        }
                        Ok(())
                    },
                    run_again(&fx),
                )
                .await;
            }
            let unproved = unproved.load(Ordering::Relaxed);
            assert!(unproved > baseline, "{how}, stopped {stopped}");
            let catalog = fx.catalog()?;
            // The attempt is given up, not left to be resumed for ever, and
            // what was credited there before is no valid closure any more.
            assert!(
                catalog
                    .pending_paged_publications()?
                    .iter()
                    .all(|at| at.generation != unproved),
                "{how}, stopped {stopped}"
            );
            let heads = generations_at(&fx, 0, "heads")?;
            assert!(!heads.contains(&unproved), "{how}: {heads:?}");
            assert!(heads.contains(&1) && heads.contains(&baseline), "{heads:?}");
            assert!(
                catalog
                    .retained_closures(dest)?
                    .iter()
                    .all(|closure| closure.publication.generation > unproved || !closure.valid),
                "{how}, stopped {stopped}"
            );
            assert!(!catalog.prune_barrier_met(dest)?);
            // The piece stays as it is: the catalogs that follow inherit
            // nothing from it, and two of them are the valid pair above the
            // barrier (each run here makes a version, which a prune does not).
            run_again(&fx).await?;
            run_again(&fx).await?;
            let catalog = fx.catalog()?;
            assert_eq!(catalog.pending_paged_publications()?.len(), 0);
            let retained = catalog.retained_closures(dest)?;
            assert_eq!(retained.len(), 2);
            assert!(
                retained
                    .iter()
                    .all(|closure| closure.valid && closure.publication.generation > unproved),
                "{how}, stopped {stopped}"
            );
            assert_eq!(
                catalog
                    .credited_publications()?
                    .first()
                    .map(|at| at.generation),
                retained.first().map(|at| at.publication.generation)
            );
            let heads = generations_at(&fx, 0, "heads")?;
            assert!(heads.contains(&1) && heads.contains(&baseline), "{heads:?}");
            assert!(!heads.contains(&unproved), "{how}: {heads:?}");
        }
    }
    Ok(())
}

fn kept_objects(
    fx: &Fixture,
    pending: &[PendingPagedPublication],
) -> Result<Vec<(PathBuf, Vec<u8>)>> {
    let catalog = fx.catalog()?;
    let destinations = catalog.destinations()?;
    let directory = publication_dir(&fx.cfg, "t");
    let mut expected = Vec::new();
    for attempt in pending {
        let at = attempt.publication;
        let dest = destinations
            .iter()
            .find(|dest| dest.id == at.dest_id)
            .context("unknown destination")?;
        let namespace = namespace_dir(Path::new(&dest.target))?;
        let manifest = directory.join(format!("{}.{}.manifest", attempt.generation, at.dest_id));
        if manifest.exists() {
            expected.push((
                remote_object(
                    &namespace,
                    "catalog-manifests",
                    &hex::encode(at.manifest.hash),
                )?,
                fs::read(manifest)?,
            ));
        }
        for file in piece_files(&fx.cfg, *attempt)? {
            let name = file
                .file_stem()
                .and_then(|name| name.to_str())
                .context("invalid piece name")?;
            let (_, hash) = name.rsplit_once('.').context("missing piece digest")?;
            expected.push((
                remote_object(&namespace, "catalog-pieces", hash)?,
                fs::read(file)?,
            ));
        }
    }
    Ok(expected)
}

#[tokio::test]
async fn paged_publication_piece_and_manifest_conflicts_are_local() -> Result<()> {
    for conflict in ["catalog-pieces", "catalog-manifests"] {
        conflict_at(conflict).await?;
    }
    Ok(())
}

async fn conflict_at(kind: &str) -> Result<()> {
    let fx = setup(2).await?;
    let catalog = fx.catalog()?;
    let a = catalog
        .destinations()?
        .first()
        .context("first destination")?
        .id;
    let config = fx.cfg.clone();
    let namespace = namespace_dir(fx.dests.first().context("first disk")?)?;
    let kind_owned = kind.to_owned();
    with_hook(
        move |event| {
            if matches!(event, Event::Kept) {
                let pending = SqliteCatalog::open_to_read(&config.join("t.db"))?
                    .pending_paged_publications()?;
                let first = pending
                    .iter()
                    .find(|at| at.publication.dest_id == a)
                    .context("no pending attempt")?;
                let hash = if kind_owned == "catalog-pieces" {
                    let files = piece_files(&config, *first)?;
                    let name = files
                        .first()
                        .and_then(|path| path.file_stem())
                        .and_then(|name| name.to_str())
                        .context("no piece")?;
                    name.rsplit_once('.')
                        .context("no piece digest")?
                        .1
                        .to_owned()
                } else {
                    hex::encode(first.publication.manifest.hash)
                };
                let path = remote_object(&namespace, &kind_owned, &hash)?;
                fs::create_dir_all(path.parent().context("no parent")?)?;
                fs::write(path, b"foreign object")?;
            }
            Ok(())
        },
        run_again(&fx),
    )
    .await?;
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(catalog.owed_publication(&[a])?, [a]);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1]);
    assert_eq!(generations_at(&fx, 1, "heads")?, [1, 2]);
    assert!(catalog.head_evidence(a, 2)?.ours.is_some());

    let namespace = namespace_dir(fx.dests.first().context("first disk")?)?;
    let path = files_below(&namespace.join(kind))?
        .into_iter()
        .find_map(|(path, bytes)| (bytes == b"foreign object").then_some(path))
        .context("missing foreign object")?;
    assert_eq!(fs::read(&path)?, b"foreign object");
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [3, 2]);
    assert_eq!(sealed(&fx)?, [true; 2]);
    assert_eq!(fs::read(path)?, b"foreign object");
    assert_eq!(catalog.owed_publication(&[a])?, [] as [i64; 0]);
    Ok(())
}

#[tokio::test]
async fn paged_publication_lost_kept_bytes_after_head_preserve_fence_evidence() -> Result<()> {
    let fx = setup(2).await?;
    let catalog = fx.catalog()?;
    let [a, b] = catalog
        .destinations()?
        .try_into()
        .map_err(|_| anyhow!("expected two destinations"))?;
    let (id, sibling) = (a.id, b.id);
    let err = with_hook(
        move |event| {
            anyhow::ensure!(event != Event::Head(id), "stopped after head");
            anyhow::ensure!(
                event != Event::Manifest(sibling),
                "stopped sibling before head"
            );
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("publication did not stop")?;
    assert!(format!("{err:#}").contains("stopped after head"));
    assert_eq!(acked(&fx)?, [1, 1]);
    let pending = catalog.pending_paged_publications()?;
    let [first, second] = pending.as_slice() else {
        anyhow::bail!("expected two pending heads")
    };
    let sibling = kept_objects(&fx, &[*second])?;
    let pieces = piece_files(&fx.cfg, *first)?;
    fs::remove_file(pieces.first().context("no kept piece")?)?;

    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [3, 2]);
    assert_eq!(sealed(&fx)?, [true; 2]);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2, 3]);
    assert_eq!(
        catalog.head_evidence(a.id, 2)?.ours,
        Some(first.publication.head)
    );
    assert_eq!(catalog.owed_publication(&[a.id, b.id])?, [] as [i64; 0]);
    for (path, bytes) in sibling {
        assert_eq!(fs::read(path)?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_checks_changed_and_compacted_pages_before_recording_heads() -> Result<()>
{
    flip_page(false).await?;
    flip_page(true).await
}

#[tokio::test]
async fn a_full_publication_plan_reports_the_temporary_directory_after_recording_the_version()
-> Result<()> {
    let fx = setup(1).await?;
    let temp = tempfile::tempdir()?;
    let temp = temp.path().canonicalize()?;
    let before = fx.catalog()?.latest_version()?.context("initial version")?;
    let run = with_hook(
        |event| {
            if matches!(event, Event::Hashed(_)) {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                    None,
                )
                .into());
            }
            Ok(())
        },
        run_again_in(&fx, Some(temp.clone())),
    )
    .await?;
    let [outcome] = run.destinations.as_slice() else {
        anyhow::bail!("expected one destination");
    };
    let crate::engine::run::DestinationOutcome::Failed(reason) = &outcome.outcome else {
        anyhow::bail!("expected a publication failure");
    };
    let temp = crate::utils::format::escaped_path(&temp);
    assert!(
        reason.contains(&format!("temporary directory {temp}")),
        "{reason}"
    );
    assert!(!reason.contains("configuration directory"), "{reason}");
    assert!(reason.contains("SQLITE_TMPDIR or TMPDIR"), "{reason}");
    assert!(reason.contains("not at a destination"), "{reason}");
    assert!(!reason.contains("No new version was recorded"), "{reason}");
    assert_eq!(fx.catalog()?.latest_version()?, Some(before + 1));
    Ok(())
}

async fn flip_page(compacting: bool) -> Result<()> {
    let fx = setup(1).await?;
    if compacting {
        pad(&fx)?;
        let [old] = fx
            .catalog()?
            .credited_publications()?
            .try_into()
            .map_err(|_| anyhow!("expected one credit"))?;
        {
            let _lock = fx.lock()?;
            fx.catalog()?.require_fresh_publication(old.dest_id)?;
        }
        run_again(&fx).await?;
    }
    let catalog = fx.catalog()?;
    let previous = catalog.credited_publications()?;
    let [credit] = previous.as_slice() else {
        anyhow::bail!("expected one credit")
    };
    let generation = credit.generation + 1;
    let page = if compacting { 100 } else { 1 };
    let run = with_hook(
        move |event| {
            match event {
                // Drive the compaction case with the first 100 slots of the
                // original image. Its inherited 1,024-slot piece must be repacked.
                Event::Snapshot(path) if compacting => {
                    fs::OpenOptions::new()
                        .write(true)
                        .open(path)?
                        .set_len(100 * u64::from(PAGE_SIZE))?;
                }
                // Ensure the selected page differs from its credited slot.
                Event::Snapshot(path) | Event::Hashed(path) => flip_snapshot_byte(&path, page)?,
                _ => {}
            }
            Ok(())
        },
        run_again(&fx),
    )
    .await?;
    assert!(
        matches!(run.destinations.as_slice(), [outcome]
        if matches!(&outcome.outcome, crate::engine::run::DestinationOutcome::Failed(reason)
            if reason.contains(&format!("page {page} changed after hashing")))),
        "{:?}",
        run.destinations
    );
    assert_eq!(catalog.credited_publications()?, previous);
    assert!(
        catalog
            .head_evidence(credit.dest_id, generation)?
            .ours
            .is_none()
    );
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(
        generations_at(&fx, 0, "heads")?,
        (1..generation).collect::<Vec<_>>()
    );
    assert_eq!(allocated_generation(&fx)?, generation);
    Ok(())
}

fn flip_snapshot_byte(path: &Path, page: u64) -> Result<()> {
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let offset = (page - 1) * u64::from(PAGE_SIZE);
    let mut byte = [0];
    file.read_exact_at(&mut byte, offset)?;
    let [old] = byte;
    file.write_all_at(&[old ^ 1], offset)?;
    Ok(())
}

#[tokio::test]
async fn paged_publication_reuses_confirmed_pieces_and_resumes_before_new_run_work() -> Result<()> {
    let fx = setup(1).await?;
    pad(&fx)?;
    run_again(&fx).await?;
    let catalog = fx.catalog()?;
    let [credit] = catalog
        .credited_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one credit"))?;
    let id = credit.dest_id;
    let error = with_hook(
        |event| {
            anyhow::ensure!(event != Event::Kept, "stopped after keeping bytes");
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("publication did not stop")?;
    assert!(format!("{error:#}").contains("stopped after keeping bytes"));
    let [attempt] = catalog
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one attempt"))?;
    assert!(attempt.publication.base.is_some_and(
        |base| base.generation == credit.generation && base.digest == credit.state_digest
    ));
    assert_eq!(piece_files(&fx.cfg, attempt)?.len(), 1);
    assert_eq!(catalog.latest_version()?, Some(3));
    let err = with_hook(
        move |event| {
            anyhow::ensure!(event != Event::Acknowledged(id), "stopped on resume");
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("resume did not stop")?;
    assert!(format!("{err:#}").contains("stopped on resume"));
    assert_eq!(catalog.latest_version()?, Some(3));
    assert_eq!(acked(&fx)?, [3]);
    assert_eq!(sealed(&fx)?, [true]);
    assert_eq!(catalog.owed_publication(&[id])?, [] as [i64; 0]);
    Ok(())
}

#[tokio::test]
async fn paged_publication_edit_keeps_shared_bytes_for_a_pending_sibling() -> Result<()> {
    let fx = setup(2).await?;
    let error = with_hook(
        |event| {
            anyhow::ensure!(event != Event::Kept, "stopped after keeping bytes");
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("publication did not stop")?;
    assert!(format!("{error:#}").contains("stopped after keeping bytes"));
    let catalog = fx.catalog()?;
    let [removed, sibling] = catalog
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected two pending attempts"))?;
    let expected = kept_objects(&fx, &[sibling])?;
    let disk = fx.dests.get(1).context("sibling disk")?;
    crate::engine::testing::set_destinations(&fx.cfg, "t", &[disk])?;
    assert_eq!(catalog.pending_paged_publications()?, [sibling]);
    assert_eq!(piece_files(&fx.cfg, removed)?, [] as [PathBuf; 0]);
    assert_eq!(piece_files(&fx.cfg, sibling)?.len(), 1);
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(generations_at(&fx, 1, "heads")?, [1, 2, 3]);
    for (path, bytes) in expected {
        assert_eq!(fs::read(path)?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_snapshot_is_private() -> Result<()> {
    use std::{os::unix::fs::PermissionsExt as _, process::Command};

    const CHILD: &str = "BACKUP_TEST_PAGED_SNAPSHOT_UMASK";
    if std::env::var_os(CHILD).is_none() {
        let thread = std::thread::current();
        let test = thread.name().context("missing test name")?;
        let output = Command::new("sh")
            .args(["-c", "umask 0002; exec \"$@\"", "sh"])
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, "1")
            .output()?;
        anyhow::ensure!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return Ok(());
    }

    let fx = setup(1).await?;
    let base = fx.tmp.path().join("shared");
    fs::create_dir(&base)?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o775))?;
    let shared = base.clone();
    let checked = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&checked);
    let run = with_hook(
        move |event| {
            if let Event::Snapshot(path) = event {
                let directory = path.parent().context("snapshot parent")?;
                assert_eq!(directory.parent(), Some(shared.as_path()));
                assert_eq!(fs::metadata(directory)?.permissions().mode() & 0o777, 0o700);
                let snapshot = fs::symlink_metadata(path)?;
                assert!(snapshot.is_file() && snapshot.len() > 0);
                assert_eq!(snapshot.permissions().mode() & 0o777, 0o600);
                count.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        },
        run_again_in(&fx, Some(base.clone())),
    )
    .await?;
    assert_eq!(checked.load(Ordering::Relaxed), 1);
    assert_eq!(run.version, 2);
    assert_eq!(acked(&fx)?, [2]);
    assert_eq!(fs::read_dir(base)?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn paged_publication_sweep_keeps_foreign_names() -> Result<()> {
    let fx = setup(1).await?;
    let directory = publication_dir(&fx.cfg, "t");
    let foreign = [
        directory.join(".paged-keep-personal-notes.txt"),
        directory.join(format!("1.1.{}.piece", "A".repeat(64))),
        directory.join(format!("01.shared.{}.piece", "a".repeat(64))),
        directory.join("01.catalog"),
        directory.join("0.catalog"),
        directory.join("0.1.state"),
        directory.join("1.+1.state"),
        directory.join("notes.copying"),
        directory.join("0.1.state.copying"),
        directory.join("1.1.state.copying.copying"),
    ];
    for path in &foreign {
        fs::write(path, b"personal notes")?;
    }
    // Copies stopped before they were renamed into place.
    let stopped = [
        directory.join("7.1.state.copying"),
        directory.join("7.1.manifest.copying"),
        directory.join(format!("7.shared.{}.piece.copying", "a".repeat(64))),
        directory.join(format!("7.1.{}.piece.copying", "b".repeat(64))),
    ];
    for path in &stopped {
        fs::write(path, b"short")?;
    }
    run_again(&fx).await?;
    for path in &foreign {
        assert_eq!(fs::read(path)?, b"personal notes");
    }
    for path in &stopped {
        assert!(!path.exists(), "{}", path.to_string_lossy());
    }
    run_again(&fx).await?;
    assert_eq!(acked(&fx)?, [3]);
    for path in &foreign {
        assert_eq!(fs::read(path)?, b"personal notes");
    }
    Ok(())
}

async fn stop_after_keep(fx: &Fixture) -> Result<Vec<PendingPagedPublication>> {
    let err = with_hook(
        |event| {
            anyhow::ensure!(event != Event::Kept, "stopped after keep");
            Ok(())
        },
        run_again(fx),
    )
    .await
    .err()
    .context("did not stop after keep")?;
    assert!(format!("{err:#}").contains("stopped after keep"), "{err:#}");
    fx.catalog()?.pending_paged_publications()
}

fn kept_path(fx: &Fixture, generation: u64, id: i64, suffix: &str) -> PathBuf {
    publication_dir(&fx.cfg, "t").join(format!("{generation}.{id}.{suffix}"))
}

#[tokio::test]
async fn paged_publication_lost_pending_state_preserves_reuse() -> Result<()> {
    for corrupt in [false, true] {
        Box::pin(lost_state(false, corrupt)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_lost_credited_state_requires_fresh_pieces() -> Result<()> {
    for corrupt in [false, true] {
        Box::pin(lost_state(true, corrupt)).await?;
    }
    Ok(())
}

async fn lost_state(credited: bool, corrupt: bool) -> Result<()> {
    let fx = setup(1).await?;
    pad(&fx)?;
    run_again(&fx).await?;
    let catalog = fx.catalog()?;
    let [base] = catalog
        .credited_publications()?
        .try_into()
        .map_err(|_| anyhow!("one credit"))?;
    fs::write(fx.src.join("a.txt"), b"changed file")?;
    let [pending] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("one attempt"))?;
    assert!(pending.publication.base.is_some());
    let generation = if credited {
        base.generation
    } else {
        pending.generation
    };
    let lost = kept_path(&fx, generation, base.dest_id, "state");
    if corrupt {
        let file = fs::OpenOptions::new().write(true).open(lost)?;
        file.write_all_at(b"bad state", 0)?;
    } else {
        fs::remove_file(lost)?;
    }

    let [retry] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("one retry"))?;
    assert_eq!(retry.generation, 4);
    assert_eq!(acked(&fx)?, [2]);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2]);
    assert_eq!(
        retry.publication.base,
        if credited {
            None
        } else {
            pending.publication.base
        }
    );
    assert_eq!(
        piece_files(&fx.cfg, retry)?.len(),
        if credited { 2 } else { 1 }
    );
    assert_eq!(
        catalog.head_evidence(base.dest_id, 3)?.ours,
        Some(pending.publication.head)
    );
    let [old] = catalog
        .credited_publications()?
        .try_into()
        .map_err(|_| anyhow!("one old credit"))?;
    assert_eq!(old.fresh_required, credited);

    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [4]);
    assert_eq!(sealed(&fx)?, [true]);
    assert_eq!(catalog.latest_version()?, Some(4));
    let old_hash = blake3_keyed_bytes(b"hello world", &fx.naming_key);
    let changed_hash = blake3_keyed_bytes(b"changed file", &fx.naming_key);
    for (version, hash) in [
        (1, old_hash),
        (2, old_hash),
        (3, changed_hash),
        (4, changed_hash),
    ] {
        let [entry] = catalog
            .restore_entries(version)?
            .try_into()
            .map_err(|_| anyhow!("one file"))?;
        assert_eq!(entry.hash, hash);
    }
    assert_eq!(restore_content(&fx, &changed_hash).await?, b"changed file");
    Ok(())
}

#[tokio::test]
async fn paged_publication_non_file_kept_manifest_is_lost() -> Result<()> {
    for socket in [true, false] {
        let fx = setup(2).await?;
        let [first, second] = stop_after_keep(&fx)
            .await?
            .try_into()
            .map_err(|_| anyhow!("two attempts"))?;
        let path = kept_path(&fx, 2, first.publication.dest_id, "manifest");
        fs::remove_file(&path)?;
        let _socket = if socket {
            Some(std::os::unix::net::UnixListener::bind(&path)?)
        } else {
            let status = std::process::Command::new("mkfifo").arg(path).status()?;
            anyhow::ensure!(status.success(), "cannot create kept FIFO");
            None
        };
        let expected = kept_objects(&fx, &[second])?;
        let report = repair(&fx).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(acked(&fx)?, [3, 2]);
        assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
        for (path, bytes) in expected {
            assert_eq!(fs::read(path)?, bytes);
        }
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_uncertain_kept_read_stays_pending() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = setup(2).await?;
    let [first, second] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("two attempts"))?;
    let path = kept_path(&fx, 2, first.publication.dest_id, "manifest");
    let expected = kept_objects(&fx, &[first, second])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
    if fs::File::open(&path).is_err() {
        let report = repair(&fx).await?;
        assert!(!report.troubles.is_empty());
        assert_eq!(acked(&fx)?, [1, 2]);
        assert_eq!(fx.catalog()?.pending_paged_publications()?, [first]);
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [2, 2]);
    for (path, bytes) in expected {
        assert_eq!(fs::read(path)?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_acknowledgment_refusal_is_local() -> Result<()> {
    let fx = setup(2).await?;
    let catalog = fx.catalog()?;
    let [a, b] = catalog
        .destinations()?
        .try_into()
        .map_err(|_| anyhow!("two destinations"))?;
    let a_id = a.id;
    let ledger = catalog.clone();
    let run = with_hook(
        move |event| {
            if event == Event::Head(a_id) {
                ledger.raise_floor(a_id, 2, &[9; 32])?;
            }
            Ok(())
        },
        run_again(&fx),
    )
    .await?;
    assert!(matches!(
        run.destinations.as_slice(),
        [first, second]
            if matches!(&first.outcome, crate::engine::run::DestinationOutcome::Failed(reason)
                if reason.contains("another head of that generation is on record"))
            && second.sealed
    ));
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(sealed(&fx)?, [false, true]);
    assert_eq!(catalog.owed_publication(&[a_id, b.id])?, [a_id]);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2]);
    assert_eq!(generations_at(&fx, 1, "heads")?, [1, 2]);
    Ok(())
}

#[tokio::test]
async fn paged_publication_uncertain_create_retries_exact_kept_objects() -> Result<()> {
    let fx = setup(2).await?;
    let catalog = fx.catalog()?;
    let [a, b] = catalog
        .destinations()?
        .try_into()
        .map_err(|_| anyhow!("two destinations"))?;
    let [first, second] = fx.dests.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let blocked = namespace_dir(first)?.join("catalog-manifests");
    let aside = fx.tmp.path().join("prior-manifests");
    fs::rename(&blocked, &aside)?;
    fs::write(&blocked, b"blocks directory creation")?;
    run_again(&fx).await?;
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(sealed(&fx)?, [false, true]);
    assert_eq!(catalog.owed_publication(&[a.id, b.id])?, [a.id]);
    let [pending] = catalog
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("one pending attempt"))?;
    assert_eq!((pending.generation, pending.publication.dest_id), (2, a.id));
    let expected = kept_objects(&fx, &[pending])?;
    let sibling = remote_files(second)?;
    assert_eq!(generations_at(&fx, 0, "heads")?, [1]);
    assert_eq!(generations_at(&fx, 1, "heads")?, [1, 2]);
    assert_eq!(fs::read(&blocked)?, b"blocks directory creation");
    fs::remove_file(&blocked)?;
    fs::rename(aside, blocked)?;
    for (path, bytes) in &expected {
        if path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            == Some(std::ffi::OsStr::new("catalog-pieces"))
        {
            assert_eq!(&fs::read(path)?, bytes);
        } else {
            assert!(!path.exists());
        }
    }
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [2, 2]);
    assert_eq!(sealed(&fx)?, [true; 2]);
    assert_eq!(allocated_generation(&fx)?, 2);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(remote_files(second)?, sibling);
    for (path, bytes) in expected {
        assert_eq!(fs::read(path)?, bytes);
    }
    let head = fs::read(namespace_dir(first)?.join("heads/2"))?;
    assert_eq!(blake3::hash(&head).as_bytes(), &pending.publication.head);
    Ok(())
}

#[tokio::test]
async fn paged_publication_declines_an_uncredited_base_on_resume() -> Result<()> {
    for stale in [false, true] {
        resume_after_withdrawal(stale).await?;
    }
    Ok(())
}

async fn resume_after_withdrawal(stale: bool) -> Result<()> {
    let fx = setup(1).await?;
    pad(&fx)?;
    run_again(&fx).await?;
    let catalog = fx.catalog()?;
    let [pending] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("one attempt"))?;
    let id = pending.publication.dest_id;
    assert!(pending.publication.base.is_some());
    {
        let _lock = fx.lock()?;
        if stale {
            // Leave a stale attempt behind to exercise resume's independent credit check.
            let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
            db.execute(
                "UPDATE DestinationAttempts SET acked_gen = 0, acked_state_digest = NULL WHERE dest_id = ?1",
                [id],
            )?;
            assert_eq!(catalog.pending_paged_publications()?, [pending]);
        } else {
            catalog.withdraw_credit(id, 2, &[])?;
            assert_eq!(catalog.pending_paged_publications()?, []);
        }
    }
    let [retry] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("one retry"))?;
    assert_eq!(retry.generation, pending.generation + 1);
    assert_eq!(retry.publication.base, None);
    assert_eq!(acked(&fx)?, [0]);
    assert_eq!(sealed(&fx)?, [false]);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2]);
    assert_eq!(
        catalog.head_evidence(id, 3)?.ours,
        Some(pending.publication.head)
    );
    assert_eq!(piece_files(&fx.cfg, retry)?.len(), 2);

    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [4]);
    assert_eq!(sealed(&fx)?, [true]);
    Ok(())
}

#[tokio::test]
async fn paged_publication_foreign_head_is_left_in_place() -> Result<()> {
    let fx = setup(2).await?;
    let [first, second] = fx.dests.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let path = namespace_dir(first)?.join("heads/2");
    let foreign = path.clone();
    let run = with_hook(
        move |event| {
            if event == Event::Kept {
                fs::write(&foreign, b"foreign head")?;
            }
            Ok(())
        },
        run_again(&fx),
    )
    .await?;
    assert!(matches!(
        run.destinations.as_slice(),
        [a, b]
            if matches!(&a.outcome, crate::engine::run::DestinationOutcome::Failed(reason)
                if reason.contains("another object has its name"))
            && b.sealed
    ));
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    assert_eq!(fs::read(path)?, b"foreign head");
    let sibling = remote_files(second)?;
    let report = repair(&fx).await?;
    assert!(!report.troubles.is_empty());
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(remote_files(second)?, sibling);
    Ok(())
}

#[tokio::test]
async fn paged_publication_bad_pending_head_is_local() -> Result<()> {
    let fx = setup(2).await?;
    let [a, b] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("two attempts"))?;
    {
        let _lock = fx.lock()?;
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        db.execute(
            "UPDATE PublicationHeads SET manifest_len = ?1 WHERE gen = 2 AND dest_id = ?2",
            [i64::MAX, a.publication.dest_id],
        )?;
    }
    let id = b.publication.dest_id;
    let err = with_hook(
        move |event| {
            anyhow::ensure!(
                event != Event::Acknowledged(id),
                "stopped after sibling acknowledgment"
            );
            Ok(())
        },
        repair_command(&fx),
    )
    .await
    .err()
    .context("did not acknowledge the sibling")?;
    assert!(
        format!("{err:#}").contains("stopped after sibling acknowledgment"),
        "{err:#}"
    );
    assert_eq!(acked(&fx)?, [1, 2]);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1]);
    assert_eq!(generations_at(&fx, 1, "heads")?, [1, 2]);
    Ok(())
}

/// The kept head of an attempt that a recipient's slot was given to when
/// it was made (a slot the catalog does not give now) is the head resume
/// sends, not one made again from the catalog, and it is acknowledged.
#[tokio::test]
async fn paged_publication_resume_sends_the_head_the_attempt_kept() -> Result<()> {
    use crate::engine::catalog_pages::{
        head::Head,
        slot::{SLOT_LEN, Slot},
    };

    let fx = setup(1).await?;
    let [pending] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("one attempt"))?;
    let (generation, id) = (pending.generation, pending.publication.dest_id);
    let kept = kept_path(&fx, generation, id, "head");
    let made = fs::read(&kept)?;
    assert_eq!(blake3::hash(&made).as_bytes(), &pending.publication.head);
    let key = &fx.keys.catalog_key;
    let ident = fx
        .catalog()?
        .destinations()?
        .first()
        .and_then(|dest| dest.ident)
        .context("no marker")?;
    let head = Head::decode(key, &made, Generation::new(generation)?, ident)?;
    let with_slot = head.encode(key, &[Slot([5; SLOT_LEN])])?;
    assert_ne!(with_slot, head.encode(key, &[])?);
    fs::write(&kept, &with_slot)?;
    {
        let _lock = fx.lock()?;
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        db.execute(
            "UPDATE PublicationHeads SET head_digest = ?1 WHERE gen = ?2 AND dest_id = ?3",
            rusqlite::params![
                blake3::hash(&with_slot).as_bytes().to_vec(),
                i64::try_from(generation)?,
                id
            ],
        )?;
    }
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [i64::try_from(generation)?]);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    let dest = fx.dests.first().context("one disk")?;
    let sent = fs::read(namespace_dir(dest)?.join(format!("heads/{generation}")))?;
    assert_eq!(sent, with_slot);
    assert!(!kept.exists());
    Ok(())
}

/// A kept head that is missing, or of other bytes than the digest the
/// attempt recorded, leaves the attempt's bytes lost: resume gives it up
/// without sending a head, and the next publication succeeds.
#[tokio::test]
async fn paged_publication_lost_kept_head_gives_the_attempt_up() -> Result<()> {
    for missing in [true, false] {
        let fx = setup(2).await?;
        let [first, second] = stop_after_keep(&fx)
            .await?
            .try_into()
            .map_err(|_| anyhow!("two attempts"))?;
        let path = kept_path(&fx, 2, first.publication.dest_id, "head");
        if missing {
            fs::remove_file(&path)?;
        } else {
            let mut bytes = fs::read(&path)?;
            *bytes.last_mut().context("empty head")? ^= 1;
            fs::write(&path, bytes)?;
        }
        let expected = kept_objects(&fx, &[second])?;
        let report = repair(&fx).await?;
        assert!(
            report.troubles.is_empty(),
            "{missing}: {:?}",
            report.troubles
        );
        assert_eq!(acked(&fx)?, [3, 2], "{missing}");
        assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
        assert_eq!(generations_at(&fx, 0, "heads")?, [1, 3], "{missing}");
        for (path, bytes) in expected {
            assert_eq!(fs::read(path)?, bytes);
        }
    }
    Ok(())
}

/// A resume records what it finds lost at one destination also when a hard
/// error stops it while it finishes at the others.
#[tokio::test]
async fn paged_publication_a_lost_attempt_is_given_up_before_others_can_stop_it() -> Result<()> {
    let fx = setup(5).await?;
    let pending = stop_after_keep(&fx).await?;
    let [others @ .., lost] = pending.as_slice() else {
        anyhow::bail!("no attempts");
    };
    assert_eq!(others.len(), 4);
    let lost = lost.publication.dest_id;
    fs::remove_file(kept_path(&fx, 2, lost, "head"))?;
    let err = with_hook(
        |event| {
            anyhow::ensure!(!matches!(event, Event::Manifest(_)), "stopped at the first");
            Ok(())
        },
        repair_command(&fx),
    )
    .await
    .err()
    .context("the hard error was ignored")?;
    assert!(
        format!("{err:#}").contains("stopped at the first"),
        "{err:#}"
    );
    assert_eq!(fx.catalog()?.pending_paged_publications()?, others);
    assert_eq!(acked(&fx)?, [1; 5]);
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [2, 2, 2, 2, 3]);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    Ok(())
}

/// The sweep that follows a resume keeps the head of an attempt still
/// pending and removes the head of one that was settled; the pending one's
/// goes once it is settled too.
#[tokio::test]
async fn paged_publication_sweep_keeps_the_head_of_a_pending_attempt() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = setup(2).await?;
    let [first, second] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("two attempts"))?;
    let head = |attempt: PendingPagedPublication| {
        kept_path(&fx, attempt.generation, attempt.publication.dest_id, "head")
    };
    assert!(head(first).exists() && head(second).exists());
    let manifest = kept_path(&fx, 2, first.publication.dest_id, "manifest");
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o000))?;
    if fs::File::open(&manifest).is_err() {
        let report = repair(&fx).await?;
        assert!(!report.troubles.is_empty());
        assert_eq!(fx.catalog()?.pending_paged_publications()?, [first]);
        assert!(head(first).exists());
        assert!(!head(second).exists());
    }
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600))?;
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [2, 2]);
    assert!(!head(first).exists() && !head(second).exists());
    Ok(())
}
