use super::*;
use crate::engine::{
    catalog_pages::state::Closure,
    publish::credited_closure,
    recover::Recovery,
    restore::{RestoreOptions, restore, select},
};
use crate::storage::s3::mock::{self, Reply};
use crate::utils::hash::BlobDigest;
use std::sync::atomic::AtomicBool;

const OLD: &[u8] = b"hello world";
const NEW: &[u8] = b"changed file";
const STEADY: &[u8] = b"unchanged";

async fn two_files() -> Result<Fixture> {
    build_with(&[("a.txt", OLD), ("steady", STEADY)], 1, false, pad_catalog).await
}

fn disk(fx: &Fixture) -> Result<&Path> {
    Ok(fx.dests.first().context("missing destination")?)
}

fn one_credit(fx: &Fixture) -> Result<CreditedPublication> {
    let [credit] = fx
        .catalog()?
        .credited_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one credit"))?;
    Ok(credit)
}

async fn closure(fx: &Fixture, credit: CreditedPublication) -> Result<Closure> {
    match credited_closure((&fx.cfg, "t"), &Scratch::new(&fx.cfg), credit).await {
        Evidence::Valid(closure) => Ok(closure),
        Evidence::Lost => Err(anyhow!("expected kept state")),
        Evidence::Unread(err) => Err(err),
    }
}

async fn pending_edit(fx: &Fixture) -> Result<PendingPagedPublication> {
    fs::write(fx.src.join("a.txt"), NEW)?;
    let [attempt] = stop_after_keep(fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("expected one pending edit"))?;
    Ok(attempt)
}

async fn pending_after_head(fx: &Fixture, id: i64) -> Result<PendingPagedPublication> {
    fs::write(fx.src.join("a.txt"), NEW)?;
    let err = with_hook(
        move |event| {
            anyhow::ensure!(
                event != Event::Head(id),
                "stopped after writing the pending head"
            );
            Ok(())
        },
        run_again(fx),
    )
    .await
    .err()
    .context("run did not stop after writing the head")?;
    assert!(format!("{err:#}").contains("stopped after writing the pending head"));
    let [pending] = fx
        .catalog()?
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one pending head"))?;
    Ok(pending)
}

async fn inherited_piece(
    fx: &Fixture,
    old: CreditedPublication,
    attempt: PendingPagedPublication,
) -> Result<PathBuf> {
    let piece = inherited_digest(fx, old, attempt).await?;
    remote_object(
        &namespace_dir(disk(fx)?)?,
        "catalog-pieces",
        &hex::encode(piece.hash),
    )
}

async fn inherited_digest(
    fx: &Fixture,
    old: CreditedPublication,
    attempt: PendingPagedPublication,
) -> Result<BlobDigest> {
    let next = closure(
        fx,
        CreditedPublication {
            generation: attempt.generation,
            manifest: attempt.publication.manifest,
            state_digest: attempt.publication.state_digest,
            ..old
        },
    )
    .await?;
    let prior = closure(fx, old)
        .await?
        .pieces()
        .collect::<Result<Vec<_>>>()?;
    let pieces = next.pieces().collect::<Result<Vec<_>>>()?;
    let piece = pieces
        .iter()
        .find(|piece| prior.contains(piece))
        .context("pending attempt has no inherited piece")?;
    Ok(piece.sealed)
}

async fn restore_versions(fx: &Fixture, generation: u64) -> Result<()> {
    restore_through(fx, generation, 2).await
}

async fn restore_through(fx: &Fixture, generation: u64, latest: i64) -> Result<()> {
    restore_from(fx, disk(fx)?, generation, latest).await
}

async fn restore_from(fx: &Fixture, disk: &Path, generation: u64, latest: i64) -> Result<()> {
    let cfg = fx.tmp.path().join("recovered");
    crate::engine::create::make_config_dir(&cfg)?;
    let phrase = zeroize::Zeroizing::new(fx.mnemonic.to_string());
    let recovered = Recovery::begin(&cfg, "t")?
        .recover(
            disk.to_str().context("test destination path")?,
            None,
            || Ok(phrase),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(
        (recovered.generation, recovered.version),
        (generation, u64::try_from(latest)?)
    );
    for version in 1..=latest {
        let bytes = if version == 1 { OLD } else { NEW };
        let into = fx.tmp.path().join(format!("restore-{version}"));
        fs::create_dir(&into)?;
        let selection = select(&cfg, "t", None, Some(version))?.context("expected a version")?;
        let report = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: None,
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(report.restored, 2);
        let restored = into.join(fx.src.strip_prefix("/")?);
        assert_eq!(fs::read(restored.join("a.txt"))?, bytes);
        assert_eq!(fs::read(restored.join("steady"))?, STEADY);
    }
    Ok(())
}

async fn repair_at_depth(fx: &Fixture, depth: Depth) -> Result<VerifyReport> {
    verify_to(
        &fx.cfg,
        "t",
        Some(fx.lock()?),
        Some(fx.keys.clone()),
        depth,
        None,
    )
    .await
}

#[derive(Clone, Copy)]
enum Loss {
    Piece,
    SameLength,
    Longer,
    Head,
    Manifest,
}

#[tokio::test]
async fn paged_dependencies_withdraw_credit_before_resuming_an_inherited_piece_or_head()
-> Result<()> {
    for loss in [Loss::Piece, Loss::SameLength, Loss::Head] {
        Box::pin(cancel_and_restart(loss, true)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_a_lost_manifest_is_replaced_after_cancelling_its_pending_successor()
-> Result<()> {
    Box::pin(cancel_and_restart(Loss::Manifest, false)).await
}

#[tokio::test]
async fn paged_dependencies_size_check_confirms_a_longer_piece() -> Result<()> {
    Box::pin(cancel_and_restart(Loss::Longer, false)).await
}

async fn cancel_and_restart(loss: Loss, stop: bool) -> Result<()> {
    let fx = two_files().await?;
    let catalog = fx.catalog()?;
    let credit = one_credit(&fx)?;
    let head_written = matches!(loss, Loss::Head);
    let pending = if head_written {
        pending_after_head(&fx, credit.dest_id).await?
    } else {
        pending_edit(&fx).await?
    };
    assert_eq!((credit.generation, pending.generation), (1, 2));
    assert!(pending.publication.base.is_some());
    assert_eq!(
        catalog.without_latest_catalog(&[credit.dest_id])?,
        [credit.dest_id]
    );
    let namespace = namespace_dir(disk(&fx)?)?;
    let (path, what) = match loss {
        Loss::Piece | Loss::SameLength | Loss::Longer => (
            inherited_piece(&fx, credit, pending).await?,
            "catalog piece",
        ),
        Loss::Head => (namespace.join("heads/1"), "head"),
        Loss::Manifest => (
            remote_object(
                &namespace,
                "catalog-manifests",
                &hex::encode(credit.manifest.hash),
            )?,
            "manifest",
        ),
    };
    let depth = if matches!(loss, Loss::SameLength) {
        let file = fs::OpenOptions::new().write(true).open(&path)?;
        file.write_all_at(b"!", 0)?;
        let shallow = verify(&fx.cfg, "t", None, None).await?;
        assert!(
            shallow
                .lost_catalogs
                .iter()
                .all(|lost| !lost.contains(what))
        );
        Depth::Bytes
    } else {
        if matches!(loss, Loss::Longer) {
            fs::OpenOptions::new()
                .append(true)
                .open(&path)?
                .write_all(b"!")?;
        } else {
            fs::remove_file(&path)?;
        }
        Depth::Size
    };
    let check = verify_to(&fx.cfg, "t", None, None, depth, None).await?;
    assert!(matches!(check.lost_catalogs.as_slice(), [problem] if problem.contains(what)));
    assert_eq!(one_credit(&fx)?, credit);
    assert_eq!(catalog.pending_paged_publications()?, [pending]);

    if stop {
        let floor = if head_written {
            (2, pending.publication.head)
        } else {
            (1, credit.head)
        };
        stop_after_withdrawal(&fx, credit, pending, depth, floor).await?;
    }
    let kept: Vec<_> = kept_objects(&fx, &[pending])?
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    let old_pieces = files_below(&namespace.join("catalog-pieces"))?;
    let report = repair_at_depth(&fx, depth).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.republished.len(), usize::from(!stop));
    if !head_written {
        assert!(kept.iter().all(|path| !path.exists()));
    }
    assert_eq!(
        generations_at(&fx, 0, "heads")?,
        if matches!(loss, Loss::Head) {
            vec![2, 3]
        } else {
            vec![1, 3]
        }
    );
    Box::pin(assert_repaired(&fx, &old_pieces)).await?;
    Ok(())
}

async fn stop_after_withdrawal(
    fx: &Fixture,
    credit: CreditedPublication,
    pending: PendingPagedPublication,
    depth: Depth,
    floor: (u64, [u8; 32]),
) -> Result<()> {
    let id = credit.dest_id;
    let before = remote_files(disk(fx)?)?;
    let error = with_hook(
        move |event| {
            anyhow::ensure!(
                event != Event::WithdrewCredit(id),
                "stopped after withdrawal"
            );
            Ok(())
        },
        repair_at_depth(fx, depth),
    )
    .await
    .err()
    .context("repair did not stop")?;
    assert!(format!("{error:#}").contains("stopped after withdrawal"));
    let catalog = fx.catalog()?;
    assert_eq!(catalog.credited_publications()?, []);
    assert!(fresh_required(fx, id)?);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(
        catalog.head_evidence(id, 2)?.ours,
        Some(pending.publication.head)
    );
    assert_eq!(
        catalog
            .destinations()?
            .first()
            .context("destination")?
            .heads
            .floor,
        Some(floor)
    );
    assert_eq!(catalog.owed_publication(&[id])?, [id]);
    assert_eq!(catalog.without_latest_catalog(&[id])?, [id]);
    assert!(
        catalog
            .version_seals(1)?
            .iter()
            .all(|seal| seal.held_at.is_some() && !seal.sealed)
    );
    assert_eq!(allocated_generation(fx)?, 2);
    assert_eq!(remote_files(disk(fx)?)?, before);
    Ok(())
}

fn fresh_required(fx: &Fixture, id: i64) -> Result<bool> {
    Ok(rusqlite::Connection::open_with_flags(
        fx.cfg.join("t.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?
    .query_row(
        "SELECT publication_fresh FROM DestinationState WHERE dest_id = ?1",
        [id],
        |row| row.get(0),
    )?)
}

async fn assert_repaired(fx: &Fixture, old_pieces: &Objects) -> Result<()> {
    let credit = one_credit(fx)?;
    assert_eq!(credit.generation, 3);
    assert!(!credit.fresh_required);
    let namespace = namespace_dir(disk(fx)?)?;
    for piece in closure(fx, credit).await?.pieces() {
        let path = remote_object(
            &namespace,
            "catalog-pieces",
            &hex::encode(piece?.sealed.hash),
        )?;
        assert!(!old_pieces.contains_key(&path));
    }
    let check = deep_check(fx).await?;
    assert!(check.troubles.is_empty());
    assert_eq!(check.lost_catalogs, Vec::<String>::new());
    assert_eq!(
        fx.catalog()?.without_latest_catalog(&[credit.dest_id])?,
        [] as [i64; 0]
    );
    for version in [1, 2] {
        assert!(
            fx.catalog()?
                .version_seals(version)?
                .iter()
                .all(|seal| seal.sealed)
        );
    }
    restore_versions(fx, 3).await
}

#[tokio::test]
async fn paged_dependencies_cancel_a_pending_map_that_names_a_lost_piece() -> Result<()> {
    let fx = two_files().await?;
    let credit = one_credit(&fx)?;
    let pending = pending_edit(&fx).await?;
    let lost = inherited_piece(&fx, credit, pending).await?;
    {
        let _lock = fx.lock()?;
        // The pending map still names the piece even if its base record is absent.
        rusqlite::Connection::open(fx.cfg.join("t.db"))?.execute(
            "UPDATE PublicationHeads SET base_gen = NULL, base_state_digest = NULL
             WHERE gen = 2 AND dest_id = ?1",
            [credit.dest_id],
        )?;
    }
    fs::remove_file(lost)?;
    stop_after_withdrawal(&fx, credit, pending, Depth::Size, (1, credit.head)).await?;
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    restore_versions(&fx, 3).await
}

#[tokio::test]
async fn paged_dependencies_a_fresh_pending_publication_puts_a_lost_piece_right() -> Result<()> {
    let fx = build_with(&[("a.txt", OLD), ("steady", STEADY)], 2, false, pad_catalog).await?;
    let catalog = fx.catalog()?;
    let [first, second] = catalog
        .credited_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected two credits"))?;
    let disk = fx.dests.get(1).context("second destination")?;
    {
        let _lock = fx.lock()?;
        catalog.require_fresh_publication(second.dest_id)?;
    }
    fs::write(fx.src.join("a.txt"), NEW)?;
    let error = with_hook(
        move |event| {
            anyhow::ensure!(
                event != Event::Acknowledged(first.dest_id),
                "stopped after acknowledging the first destination"
            );
            anyhow::ensure!(
                event != Event::Manifest(second.dest_id),
                "stopped the pending successor before its head"
            );
            Ok(())
        },
        run_again(&fx),
    )
    .await
    .err()
    .context("run did not stop")?;
    assert!(format!("{error:#}").contains("stopped after acknowledging the first destination"));
    let [pending] = catalog
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one pending successor"))?;
    assert_eq!(
        (pending.generation, pending.publication.dest_id),
        (2, second.dest_id)
    );
    assert_eq!(pending.publication.base, None);
    assert_eq!(acked(&fx)?, [2, 1]);
    let piece = first_piece(&fx, second).await?;
    fs::remove_file(remote_object(
        &namespace_dir(disk)?,
        "catalog-pieces",
        &hex::encode(piece.hash),
    )?)?;

    let report = repair(&fx).await?;
    assert_eq!(report.republished.len(), 1);
    assert!(
        report.lost_catalogs.is_empty(),
        "{:?}",
        report.lost_catalogs
    );
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(acked(&fx)?, [2, 2]);
    assert_eq!(catalog.pending_paged_publications()?, []);
    for version in [1, 2] {
        let seals = catalog.version_seals(version)?;
        assert_eq!(seals.len(), 2);
        assert!(seals.iter().all(|seal| seal.sealed));
    }
    restore_from(&fx, disk, 2, 2).await
}

async fn first_piece(fx: &Fixture, credit: CreditedPublication) -> Result<BlobDigest> {
    Ok(closure(fx, credit)
        .await?
        .pieces()
        .next()
        .context("no piece")??
        .sealed)
}

#[tokio::test]
async fn paged_dependencies_check_needs_no_temporary_directory_for_small_evidence() -> Result<()> {
    let fx = two_files().await?;
    let id = blake3_keyed_bytes(OLD, &fx.naming_key);
    fx.store(0)?.remove(&id)?;
    let missing = fx.cfg.join("missing");
    let checked = verify_to(&fx.cfg, "t", None, None, Depth::Size, Some(&missing)).await?;
    assert_eq!(checked.pack_copies.missing, 1);
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert!(
        checked.lost_catalogs.is_empty(),
        "{:?}",
        checked.lost_catalogs
    );
    assert!(!missing.exists());
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_inconsistent_credit_cannot_establish_a_loss() -> Result<()> {
    let fx = two_files().await?;
    let credit = one_credit(&fx)?;
    let piece = first_piece(&fx, credit).await?;
    fs::remove_file(remote_object(
        &namespace_dir(disk(&fx)?)?,
        "catalog-pieces",
        &hex::encode(piece.hash),
    )?)?;
    let raw = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    let before = remote_files(disk(&fx)?)?;
    for change in [
        "UPDATE DestinationAttempts SET acked_state_digest = zeroblob(32)",
        "UPDATE PublicationHeads SET state = 'cancelled';
         UPDATE DestinationAttempts SET acked_state_digest = (SELECT state_digest FROM PublicationHeads)",
    ] {
        {
            let _lock = fx.lock()?;
            raw.execute_batch(change)?;
        }
        for report in [deep_check(&fx).await?, repair(&fx).await?] {
            assert!(
                matches!(
                report.troubles.as_slice(),
                    [why] if why.contains("inconsistent publication evidence")
                ),
                "{:?}",
                report.troubles
            );
            assert!(
                report.lost_catalogs.is_empty(),
                "{:?}",
                report.lost_catalogs
            );
            assert!(report.republished.is_empty(), "{:?}", report.republished);
        }
        assert_eq!(acked(&fx)?, [1]);
        assert!(!fresh_required(&fx, credit.dest_id)?);
        assert_eq!(remote_files(disk(&fx)?)?, before);
    }
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_recheck_credit_that_changed_during_a_check() -> Result<()> {
    let fx = two_files().await?;
    let credit = one_credit(&fx)?;
    let catalog = fx.catalog()?;
    {
        let _lock = fx.lock()?;
        catalog.require_fresh_publication(credit.dest_id)?;
    }
    let pending = pending_edit(&fx).await?;
    assert_eq!(pending.publication.base, None);
    fs::remove_file(remote_object(
        &namespace_dir(disk(&fx)?)?,
        "catalog-manifests",
        &hex::encode(credit.manifest.hash),
    )?)?;
    let config = fx.cfg.clone();
    let keys = fx.keys.clone();
    let report = with_hook(
        move |event| {
            if event == Event::CheckedCredit(credit.dest_id, 1) {
                // Another command finishes while the check holds the old result.
                let config = config.clone();
                let keys = keys.clone();
                let repaired = std::thread::spawn(move || -> Result<_> {
                    stepping_runtime()?.block_on(verify(
                        &config,
                        "t",
                        Some(CatalogLock::try_acquire(&config, "t")?),
                        Some(keys),
                    ))
                })
                .join()
                .map_err(|_| anyhow!("repair thread failed"))??;
                assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
                assert_eq!(repaired.republished.len(), 1);
            }
            Ok(())
        },
        verify(&fx.cfg, "t", None, None),
    )
    .await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    let current = one_credit(&fx)?;
    assert_eq!(current.generation, pending.generation);
    assert_eq!(current.state_digest, pending.publication.state_digest);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2]);
    restore_versions(&fx, 2).await
}

#[tokio::test]
async fn paged_dependencies_check_pieces_at_an_identified_refused_destination() -> Result<()> {
    let fx = two_files().await?;
    let credit = one_credit(&fx)?;
    let pending = pending_edit(&fx).await?;
    fs::remove_file(inherited_piece(&fx, credit, pending).await?)?;
    let catalog = fx.catalog()?;
    {
        let _lock = fx.lock()?;
        catalog.raise_floor(credit.dest_id, 2, &pending.publication.head)?;
    }
    let before = remote_files(disk(&fx)?)?;
    let report = repair(&fx).await?;
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("cannot be written"))
    );
    assert!(matches!(report.lost_catalogs.as_slice(), [why] if why.contains("catalog piece")));
    assert_eq!(report.republished, Vec::<String>::new());
    assert_eq!(remote_files(disk(&fx)?)?, before);
    assert_eq!(catalog.credited_publications()?, []);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert_eq!(
        catalog.owed_publication(&[credit.dest_id])?,
        [credit.dest_id]
    );
    assert_eq!(
        catalog
            .destinations()?
            .first()
            .context("destination")?
            .heads
            .floor,
        Some((2, pending.publication.head))
    );
    Ok(())
}

async fn s3_fixture() -> Result<(Fixture, String)> {
    let prefix = format!("verify-page-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let fx = build_with(&[("a.txt", OLD)], 0, false, |cfg| {
        pad_catalog(cfg)?;
        crate::engine::testing::set_destinations(cfg, "t", &[Path::new(&target)])
    })
    .await?;
    Ok((fx, format!("{prefix}/")))
}

fn s3_requests(prefix: &str, start: usize) -> Vec<String> {
    mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(start)
        .filter(|entry| {
            entry
                .split_once(' ')
                .is_some_and(|(_, key)| key.starts_with(prefix))
        })
        .cloned()
        .collect()
}

#[tokio::test]
async fn paged_dependencies_s3_floor_refusal_sends_no_probe_writes() -> Result<()> {
    let (fx, prefix) = s3_fixture().await?;
    let credit = one_credit(&fx)?;
    let pending = pending_edit(&fx).await?;
    {
        let _lock = fx.lock()?;
        fx.catalog()?.raise_floor(
            credit.dest_id,
            pending.generation,
            &pending.publication.head,
        )?;
    }
    let start = mock::shared().0.state().log.len();
    let report = repair(&fx).await?;
    let requests = s3_requests(&prefix, start);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("below generation 2"))
    );
    assert!(
        requests
            .iter()
            .any(|entry| entry.starts_with("HEAD ") && entry.contains("/catalog-pieces/"))
    );
    assert!(
        requests
            .iter()
            .all(|entry| entry.starts_with("HEAD ") || entry.starts_with("GET ")),
        "{requests:?}"
    );
    assert_eq!(one_credit(&fx)?, credit);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, [pending]);
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_s3_probe_refusal_checks_the_closure_read_only() -> Result<()> {
    let (fx, prefix) = s3_fixture().await?;
    let credit = one_credit(&fx)?;
    let pending = pending_edit(&fx).await?;
    assert!(pending.publication.base.is_some());
    let hash = hex::encode(inherited_digest(&fx, credit, pending).await?.hash);
    let (mock, _) = mock::shared();
    let lost = s3_key(&prefix, &format!("/{hash}"))?;
    assert!(mock.state().objects.remove(&lost).is_some());
    let deny = Arc::new(AtomicBool::new(true));
    let probe = Arc::clone(&deny);
    let remote = prefix.clone();
    mock.add_hook(move |request, _| {
        (probe.load(Ordering::Relaxed)
            && request.method == "PUT"
            && request.key.starts_with(&remote)
            && request.key.contains("/.tmp/probe-"))
        .then(|| Reply::error(403, "AccessDenied").into())
    });

    let start = mock.state().log.len();
    let report = repair(&fx).await?;
    let requests = s3_requests(&prefix, start);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("probe of the create condition"))
    );
    assert!(matches!(report.lost_catalogs.as_slice(), [why] if why.contains("catalog piece")));
    assert_eq!(report.republished, Vec::<String>::new());
    let put = requests
        .iter()
        .position(|entry| entry.starts_with("PUT ") && entry.contains("/.tmp/probe-"))
        .context("no denied probe PUT")?;
    assert!(
        requests
            .iter()
            .take(put)
            .any(|entry| entry.starts_with("GET ") && entry.ends_with("/heads/1?"))
    );
    assert!(
        requests
            .iter()
            .any(|entry| entry == &format!("HEAD {lost}?"))
    );
    assert!(
        requests.iter().all(|entry| entry.starts_with("HEAD ")
            || entry.starts_with("GET ")
            || entry.contains("/.tmp/probe-")),
        "{requests:?}"
    );
    let catalog = fx.catalog()?;
    assert_eq!(acked(&fx)?, [0]);
    assert!(fresh_required(&fx, credit.dest_id)?);
    assert_eq!(catalog.pending_paged_publications()?, []);

    deny.store(false, Ordering::Relaxed);
    let start = mock.state().log.len();
    run_again(&fx).await?;
    let requests = s3_requests(&prefix, start);
    assert!(
        requests.iter().all(|entry| !entry.contains("/heads/2?")),
        "{requests:?}"
    );
    assert_eq!(one_credit(&fx)?.generation, 3);
    assert!(!fresh_required(&fx, credit.dest_id)?);
    Ok(())
}

fn s3_key(prefix: &str, suffix: &str) -> Result<String> {
    mock::shared()
        .0
        .state()
        .objects
        .keys()
        .find(|key| key.starts_with(prefix) && key.ends_with(suffix))
        .cloned()
        .context("no matching object")
}

#[tokio::test]
async fn paged_dependencies_keep_credit_and_pending_on_uncertain_reads() -> Result<()> {
    for (depth, method, what) in [
        (Depth::Bytes, "GET", "catalog piece"),
        (Depth::Size, "HEAD", "catalog piece"),
        (Depth::Bytes, "GET", "head"),
        (Depth::Bytes, "GET", "manifest"),
    ] {
        uncertain_read(depth, method, what).await?;
    }
    Ok(())
}

async fn uncertain_read(depth: Depth, method: &'static str, what: &str) -> Result<()> {
    let (fx, prefix) = s3_fixture().await?;
    let credit = one_credit(&fx)?;
    let pending = if what == "head" {
        pending_after_head(&fx, credit.dest_id).await?
    } else {
        pending_edit(&fx).await?
    };
    assert!(pending.publication.base.is_some());
    let suffix = match what {
        "head" => format!("/heads/{}", credit.generation),
        "manifest" => format!("/{}", hex::encode(credit.manifest.hash)),
        _ => format!("/{}", hex::encode(first_piece(&fx, credit).await?.hash)),
    };
    let key = s3_key(&prefix, &suffix)?;
    let (mock, _) = mock::shared();
    let objects = || {
        mock.state()
            .objects
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, bytes)| (key.clone(), bytes.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let before = objects();
    mock.add_hook(move |request, _| {
        (request.method == method && request.key == key)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let checked = verify_to(&fx.cfg, "t", None, None, depth, None).await?;
    let repaired = repair_at_depth(&fx, depth).await?;
    for report in [&checked, &repaired] {
        assert!(
            report
                .troubles
                .iter()
                .any(|trouble| trouble.contains(&format!("cannot look at the published {what}"))),
            "{:?}",
            report.troubles
        );
    }
    assert!(
        checked
            .lost_catalogs
            .iter()
            .all(|loss| loss.contains("latest version"))
    );
    assert!(
        repaired.lost_catalogs.is_empty(),
        "{:?}",
        repaired.lost_catalogs
    );
    assert_eq!(one_credit(&fx)?, credit);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, [pending]);
    assert_eq!(objects(), before);
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_pack_loss_changes_only_the_holding_of_versions_using_it() -> Result<()>
{
    let fx = two_files().await?;
    pending_edit(&fx).await?;
    repair(&fx).await?;
    let old = blake3_keyed_bytes(OLD, &fx.naming_key);
    fx.store(0)?.remove(&old)?;
    let report = repair(&fx).await?;
    assert_eq!(report.unrecoverable, vec![old.to_hex()]);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    let catalog = fx.catalog()?;
    assert!(
        matches!(catalog.version_seals(1)?.as_slice(), [seal] if seal.held_at.is_none() && !seal.sealed)
    );
    assert!(
        matches!(catalog.version_seals(2)?.as_slice(), [seal] if seal.held_at.is_some() && seal.sealed)
    );
    assert_eq!(one_credit(&fx)?.generation, 3);
    fs::write(fx.src.join("a.txt"), OLD)?;
    let report = repair(&fx).await?;
    assert!(
        report.unrecoverable.is_empty(),
        "{:?}",
        report.unrecoverable
    );
    assert!(
        matches!(catalog.version_seals(1)?.as_slice(), [seal] if seal.held_at.is_some() && seal.sealed)
    );
    restore_versions(&fx, 4).await
}

#[tokio::test]
async fn paged_dependencies_follow_a_piece_inherited_by_the_current_credit() -> Result<()> {
    let fx = two_files().await?;
    let first = one_credit(&fx)?;
    let second = pending_edit(&fx).await?;
    let inherited = inherited_piece(&fx, first, second).await?;
    repair(&fx).await?;
    let credit = one_credit(&fx)?;
    assert_eq!(credit.generation, 2);
    let [pending] = stop_after_keep(&fx)
        .await?
        .try_into()
        .map_err(|_| anyhow!("expected one pending successor"))?;
    assert!(
        pending
            .publication
            .base
            .is_some_and(|base| base.generation == 2)
    );
    fs::remove_file(inherited)?;
    let check = deep_check(&fx).await?;
    assert!(
        matches!(check.lost_catalogs.as_slice(), [problem] if problem.contains("catalog piece"))
    );
    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.republished.len(), 1);
    assert_eq!(generations_at(&fx, 0, "heads")?, [1, 2, 4]);
    restore_through(&fx, 4, 3).await
}

#[tokio::test]
async fn paged_dependencies_rebuild_missing_local_evidence_with_credit_intact() -> Result<()> {
    let fx = two_files().await?;
    let old = one_credit(&fx)?;
    pending_edit(&fx).await?;
    let kept = kept_path(&fx, old.generation, old.dest_id, "state");
    fs::remove_file(kept)?;
    let check = deep_check(&fx).await?;
    assert!(
        check
            .troubles
            .iter()
            .any(|why| why.contains("local publication state"))
    );
    assert_eq!(one_credit(&fx)?, old);

    let ledger = fx.catalog()?;
    let error = with_hook(
        move |event| {
            if event == Event::Kept {
                assert_eq!(
                    ledger.credited_publications()?,
                    [CreditedPublication {
                        fresh_required: true,
                        ..old
                    }]
                );
                assert!(matches!(ledger.version_seals(1)?.as_slice(), [seal] if seal.sealed));
                anyhow::bail!("stopped after keeping the fresh publication");
            }
            Ok(())
        },
        repair_command(&fx),
    )
    .await
    .err()
    .context("repair did not stop")?;
    assert!(format!("{error:#}").contains("stopped after keeping the fresh publication"));
    let [pending] = fx
        .catalog()?
        .pending_paged_publications()?
        .try_into()
        .map_err(|_| anyhow!("expected one fresh publication"))?;
    assert_eq!(pending.generation, 3);
    assert_eq!(pending.publication.base, None);

    let report = repair(&fx).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert!(
        matches!(report.republish_requested.as_slice(), [request] if request.contains("republish requested"))
    );
    assert!(!one_credit(&fx)?.fresh_required);
    restore_versions(&fx, 3).await
}

#[tokio::test]
async fn fresh_publication_resumes_and_all_versions_restore_after_an_unchanged_run() -> Result<()> {
    let fx = two_files().await?;
    let initial = one_credit(&fx)?;
    let prior = closure(&fx, initial)
        .await?
        .pieces()
        .collect::<Result<Vec<_>>>()?;
    {
        let _lock = fx.lock()?;
        fx.catalog()?.require_fresh_publication(initial.dest_id)?;
    }
    let pending = pending_edit(&fx).await?;
    assert_eq!(pending.publication.base, None);
    let report = repair_at_depth(&fx, Depth::Bytes).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    let fresh = one_credit(&fx)?;
    assert_eq!(fresh.generation, pending.generation);
    let pieces = closure(&fx, fresh)
        .await?
        .pieces()
        .collect::<Result<Vec<_>>>()?;
    assert!(pieces.len() >= 2);
    assert!(pieces.iter().all(|piece| !prior.contains(piece)));

    run_again(&fx).await?;
    let tip = one_credit(&fx)?;
    assert_eq!(tip.generation, fresh.generation + 1);
    assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
    restore_through(&fx, tip.generation, 3).await
}

#[tokio::test]
async fn unchanged_run_creates_one_piece_manifest_and_head() -> Result<()> {
    let (fx, prefix) = s3_fixture().await?;
    let before = one_credit(&fx)?;
    let start = mock::shared().0.state().log.len();
    run_again(&fx).await?;
    let after = one_credit(&fx)?;
    assert_eq!(after.generation, before.generation + 1);
    let requests = s3_requests(&prefix, start);
    let puts = requests.iter().filter(|entry| entry.starts_with("PUT "));
    let objects = puts
        .filter(|entry| !entry.contains("/.tmp/"))
        .collect::<Vec<_>>();
    let [piece, manifest, head] = objects.as_slice() else {
        anyhow::bail!("unexpected publication requests: {requests:?}");
    };
    assert!(piece.contains("/catalog-pieces/"));
    assert!(manifest.contains("/catalog-manifests/"));
    assert!(head.contains("/heads/"));
    Ok(())
}
