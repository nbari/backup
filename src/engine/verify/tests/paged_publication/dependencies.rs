use super::*;
use crate::engine::{
    catalog_pages::state::Closure,
    publish::credited_closure,
    recover::Recovery,
    restore::{RestoreOptions, restore, select},
};

const OLD: &[u8] = b"hello world";
const NEW: &[u8] = b"changed file";
const STEADY: &[u8] = b"unchanged";

async fn two_files() -> Result<Fixture> {
    paged(build_with(
        &[("a.txt", OLD), ("steady", STEADY)],
        1,
        false,
        pad_catalog,
    ))
    .await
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
    let digest = credit.state_digest.context("expected a paged credit")?;
    match credited_closure((&fx.cfg, "t"), &Scratch::new(&fx.cfg), credit, digest).await {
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
    let next = closure(
        fx,
        CreditedPublication {
            generation: attempt.generation,
            catalog: attempt.publication.manifest,
            state_digest: Some(attempt.publication.state_digest),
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
    remote_object(
        &namespace_dir(disk(fx)?)?,
        "catalog-pieces",
        &hex::encode(piece.sealed.hash),
    )
}

async fn restore_versions(fx: &Fixture, generation: u64) -> Result<()> {
    restore_through(fx, generation, 2).await
}

async fn restore_through(fx: &Fixture, generation: u64, latest: i64) -> Result<()> {
    let cfg = fx.tmp.path().join("recovered");
    fs::create_dir(&cfg)?;
    let phrase = zeroize::Zeroizing::new(fx.mnemonic.to_string());
    let recovered = Recovery::begin(&cfg, "t")?
        .recover(
            disk(fx)?.to_str().context("test destination path")?,
            None,
            || Ok(phrase),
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
    Head,
    Manifest,
}

#[tokio::test]
async fn paged_dependencies_withdraw_credit_before_resuming_an_inherited_piece_or_head()
-> Result<()> {
    for loss in [Loss::Piece, Loss::SameLength, Loss::Head] {
        cancel_and_restart(loss, true).await?;
    }
    Ok(())
}

#[tokio::test]
async fn paged_dependencies_a_lost_manifest_is_replaced_after_cancelling_its_pending_successor()
-> Result<()> {
    cancel_and_restart(Loss::Manifest, false).await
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
        Loss::Piece | Loss::SameLength => (
            inherited_piece(&fx, credit, pending).await?,
            "catalog piece",
        ),
        Loss::Head => (namespace.join("heads/1"), "head"),
        Loss::Manifest => (
            remote_object(
                &namespace,
                "catalog-manifests",
                &hex::encode(credit.catalog.hash),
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
        fs::remove_file(&path)?;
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
    let report = paged(repair_at_depth(&fx, depth)).await?;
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
    assert_repaired(&fx, &old_pieces).await?;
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
    assert_eq!(catalog.next_generation(0)?, Some(3));
    assert_eq!(remote_files(disk(fx)?)?, before);
    Ok(())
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
        &hex::encode(credit.catalog.hash),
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
                    stepping_runtime()?.block_on(paged(verify(
                        &config,
                        "t",
                        Some(CatalogLock::try_acquire(&config, "t")?),
                        Some(keys),
                    )))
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
    assert_eq!(current.state_digest, Some(pending.publication.state_digest));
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

#[tokio::test]
async fn paged_dependencies_keep_credit_and_pending_on_an_uncertain_piece_read() -> Result<()> {
    use crate::storage::s3::mock::{self, Reply};

    let prefix = format!("verify-page-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let fx = paged(build_with(&[("a.txt", OLD)], 0, false, |cfg| {
        pad_catalog(cfg)?;
        crate::engine::testing::set_destinations(cfg, "t", &[Path::new(&target)])
    }))
    .await?;
    let credit = one_credit(&fx)?;
    let pending = pending_edit(&fx).await?;
    assert!(pending.publication.base.is_some());
    let piece = closure(&fx, credit)
        .await?
        .pieces()
        .next()
        .context("no piece")??;
    let hash = hex::encode(piece.sealed.hash);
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
    let remote = format!("{prefix}/");
    mock.add_hook(move |request, _| {
        (request.method == "GET"
            && request.key.starts_with(&remote)
            && request.key.ends_with(&hash))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    let check = deep_check(&fx).await?;
    assert!(
        check
            .troubles
            .iter()
            .any(|trouble| trouble.contains("catalog piece"))
    );
    let report = paged(repair_at_depth(&fx, Depth::Bytes)).await?;
    assert!(
        report
            .troubles
            .iter()
            .any(|trouble| trouble.contains("catalog piece"))
    );
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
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
