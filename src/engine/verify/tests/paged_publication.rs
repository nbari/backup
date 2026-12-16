use super::*;
use crate::{
    db::sqlite::PendingPagedPublication,
    engine::{
        catalog_pages::PAGE_SIZE,
        publish::{
            paged_testing::{Event, paged, with_hook},
            publication_dir,
        },
        testing::namespace_dir,
    },
};
use std::{
    os::unix::fs::FileExt as _,
    sync::atomic::{AtomicUsize, Ordering},
};

fn pad(fx: &Fixture) -> Result<()> {
    let _lock = fx.lock()?;
    let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    db.execute_batch(
        "CREATE TABLE Padding (bytes BLOB); INSERT INTO Padding VALUES (zeroblob(5242880));",
    )?;
    Ok(())
}

async fn repair(fx: &Fixture) -> Result<VerifyReport> {
    paged(verify(
        &fx.cfg,
        "t",
        Some(fx.lock()?),
        Some(fx.keys.clone()),
    ))
    .await
}

#[derive(Clone, Copy, Debug)]
enum StopAt {
    Reservation,
    Snapshot,
    Intent,
    Kept,
    FirstPiece,
    SecondPiece,
    Manifest,
    Head,
    Acknowledgment,
    Cleanup,
}

impl StopAt {
    fn matches(self, event: &Event, pieces: &AtomicUsize, first: i64) -> bool {
        match (self, event) {
            (Self::Reservation, Event::Reserved)
            | (Self::Snapshot, Event::Snapshot(_))
            | (Self::Intent, Event::Intent)
            | (Self::Kept, Event::Kept)
            | (Self::Cleanup, Event::Cleaned) => true,
            (Self::FirstPiece | Self::SecondPiece, Event::Piece(dest, _)) if *dest == first => {
                let piece = pieces.fetch_add(1, Ordering::Relaxed);
                matches!(
                    (self, piece),
                    (Self::FirstPiece, 0) | (Self::SecondPiece, 1)
                )
            }
            (Self::Manifest, Event::Manifest(dest))
            | (Self::Head, Event::Head(dest))
            | (Self::Acknowledgment, Event::Acknowledged(dest)) => *dest == first,
            _ => false,
        }
    }

    fn final_generations(self) -> [i64; 2] {
        if matches!(self, Self::Reservation | Self::Snapshot | Self::Intent) {
            [3; 2]
        } else {
            [2; 2]
        }
    }
}

#[tokio::test]
async fn paged_publication_restarts_at_each_durable_boundary() -> Result<()> {
    for stop in [
        StopAt::Reservation,
        StopAt::Snapshot,
        StopAt::Intent,
        StopAt::Kept,
        StopAt::FirstPiece,
        StopAt::SecondPiece,
        StopAt::Manifest,
        StopAt::Head,
        StopAt::Acknowledgment,
        StopAt::Cleanup,
    ] {
        restart_at(stop)
            .await
            .with_context(|| format!("stop after {stop:?}"))?;
    }
    Ok(())
}

async fn restart_at(stop: StopAt) -> Result<()> {
    let fx = setup(2).await?;
    pad(&fx)?;
    let catalog = fx.catalog()?;
    let ids: Vec<_> = catalog.destinations()?.iter().map(|dest| dest.id).collect();
    let [first, second] = ids.as_slice() else {
        anyhow::bail!("expected two destinations")
    };
    let first = *first;
    let count = AtomicUsize::new(0);
    let err = with_hook(
        move |event| {
            anyhow::ensure!(!stop.matches(&event, &count, first), "stopped publication");
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("publication did not stop")?;
    assert!(format!("{err:#}").contains("stopped publication"));
    assert_eq!(catalog.latest_version()?, Some(2));
    let before = match stop {
        StopAt::Acknowledgment => [2, 1],
        StopAt::Cleanup => [2, 2],
        _ => [1, 1],
    };
    assert_eq!(acked(&fx)?, before);
    assert_eq!(sealed(&fx)?, before.map(|generation| generation == 2));
    assert_eq!(catalog.next_generation(0)?, Some(3));
    let pending = catalog.pending_paged_publications()?;
    assert_eq!(
        pending.len(),
        match stop {
            StopAt::Reservation | StopAt::Snapshot | StopAt::Cleanup => 0,
            StopAt::Acknowledgment => 1,
            _ => 2,
        }
    );
    let kept = kept_objects(&fx, &pending)?;
    if let [one, two] = pending.as_slice()
        && !matches!(stop, StopAt::Intent)
    {
        use std::os::unix::fs::MetadataExt as _;
        let a = piece_files(&fx.cfg, *one)?;
        let b = piece_files(&fx.cfg, *two)?;
        assert_eq!(a.len(), 2, "fixture should have two pieces");
        assert_eq!(b.len(), 2);
        assert_eq!(
            fs::metadata(a.first().context("first piece")?)?.ino(),
            fs::metadata(b.first().context("shared piece")?)?.ino()
        );
    }
    let head = namespace_dir(fx.dests.first().context("first destination")?)?.join("heads/2");
    assert_eq!(
        head.exists(),
        matches!(
            stop,
            StopAt::Head | StopAt::Acknowledgment | StopAt::Cleanup
        )
    );
    let head_before = head.exists().then(|| fs::read(&head)).transpose()?;
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    let expected = stop.final_generations();
    assert_eq!(acked(&fx)?, expected);
    assert_eq!(sealed(&fx)?, [true; 2]);
    assert_eq!(
        catalog.next_generation(0)?,
        Some(u64::try_from(
            expected.first().context("missing generation")? + 1
        )?)
    );
    assert_eq!(catalog.owed_publication(&[first, *second])?, [] as [i64; 0]);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(catalog.latest_version()?, Some(2));
    for (path, bytes) in kept {
        assert_eq!(fs::read(path)?, bytes);
    }
    if let Some(head_before) = head_before {
        assert_eq!(fs::read(head)?, head_before);
    }
    for at in pending {
        let id = at.publication.dest_id;
        assert_eq!(
            catalog.head_evidence(id, 2)?.ours,
            Some(at.publication.head)
        );
        assert_eq!(piece_files(&fx.cfg, at)?, [] as [PathBuf; 0]);
    }
    assert_eq!(fs::read_dir(publication_dir(&fx.cfg, "t"))?.count(), 2);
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
    let foreign = fs::read_dir(namespace.join(kind))?
        .next()
        .context("no shard")??
        .path();
    let path = fs::read_dir(foreign)?.next().context("no object")??.path();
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
    let id = a.id;
    let err = with_hook(
        move |event| {
            anyhow::ensure!(event != Event::Head(id), "stopped after head");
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

async fn flip_page(compacting: bool) -> Result<()> {
    let fx = setup(1).await?;
    if compacting {
        pad(&fx)?;
        paged(run_again(&fx)).await?;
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
                Event::Hashed(path) => {
                    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
                    let offset = (page - 1) * u64::from(PAGE_SIZE);
                    let mut byte = [0];
                    file.read_exact_at(&mut byte, offset)?;
                    let [old] = byte;
                    file.write_all_at(&[old ^ 1], offset)?;
                }
                _ => {}
            }
            Ok(())
        },
        run_again(&fx),
    )
    .await?;
    assert!(matches!(run.destinations.as_slice(), [outcome]
        if matches!(&outcome.outcome, crate::engine::run::DestinationOutcome::Failed(reason)
            if reason.contains(&format!("page {page} changed after hashing")))));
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
    assert_eq!(catalog.next_generation(0)?, Some(generation + 1));
    Ok(())
}

#[tokio::test]
async fn paged_publication_reuses_confirmed_pieces_and_resumes_before_new_run_work() -> Result<()> {
    let fx = setup(1).await?;
    pad(&fx)?;
    paged(run_again(&fx)).await?;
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
        |base| base.generation == credit.generation && Some(base.digest) == credit.state_digest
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
