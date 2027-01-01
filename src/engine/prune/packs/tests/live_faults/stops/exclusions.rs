use super::*;

#[tokio::test]
async fn stopped_write_stays_pending_during_settlement() -> Result<()> {
    use crate::engine::format1::{publish, with_stop};
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root reads files whatever their permissions");
        return Ok(());
    }
    let backup = Backup::new(&[false, false])?;
    let pack = backup.history_with_mixed_pack().await?;
    let catalog = backup.catalog()?;
    let (first, second) = (id_at(&backup, 0)?, id_at(&backup, 1)?);
    let lock = Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?);
    with_stop("manifest", publish(&catalog, lock, false)).await?;
    assert!(catalog.has_pending_publication(first)? && catalog.has_pending_publication(second)?);
    backup.db()?.execute(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
         SELECT pack_id, ?2, 'intended', 1 FROM Packs WHERE hash=?1",
        rusqlite::params![pack.as_bytes().as_slice(), first],
    )?;
    let path = pack_path(disk_at(&backup, 0)?, pack)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
    let (result, summary) = backup.prune(None, 0).await;
    let told = format!("{result:?} {summary:?}");
    assert!(
        result.is_err() && told.contains("stopped pack write"),
        "{told}"
    );
    assert!(!catalog.has_pending_publication(second)?, "{told}");
    assert!(catalog.has_pending_publication(first)?, "{told}");
    Ok(())
}

async fn missing(backup: &Backup) -> Result<(PackHash, Vec<u8>, PathBuf, Vec<u8>)> {
    let (pack, bytes) = with_an_accepted_loss(backup).await?;
    let odd = testing::name(&backup.catalog()?, 2)?.to_string();
    let path = namespace_dir(disk_at(backup, 0)?)?.join(&odd);
    let head = fs::read(&path)?;
    for index in [0, 1] {
        fs::remove_file(namespace_dir(disk_at(backup, index)?)?.join(&odd))?;
    }
    Ok((pack, bytes, path, head))
}

#[tokio::test]
async fn unrecorded_at_manifest_dispatch() -> Result<()> {
    during_dispatch(false).await
}

#[tokio::test]
async fn unreadable_at_manifest_dispatch() -> Result<()> {
    during_dispatch(true).await
}

async fn during_dispatch(unreadable: bool) -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let (pack, bytes, path, head) = missing(&backup).await?;
    let catalog = backup.catalog()?;
    let ident = dest(&catalog)?.ident.context("marker")?;
    let other = id_at(&backup, 1)?;
    settled_loss(&catalog)?;
    let older = testing::witnesses(&catalog, other)?
        .pop()
        .context("older")?;
    backup.db()?.execute(
        "UPDATE Format1PublicationHeads SET state='cancelled', sent=(manifest_hash IS NOT NULL)
         WHERE dest_id=?1 AND gen<=?2",
        rusqlite::params![other, i64::try_from(older.generation)?],
    )?;
    let base = namespace_dir(disk_at(&backup, 0)?)?;
    for object in archival(&base)? {
        if object.starts_with(base.join("catalog-manifests")) {
            fs::File::open(object)?.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
        }
    }
    let lost = pack_path(disk_at(&backup, 0)?, pack)?;
    let step = Arc::new(AtomicUsize::new(0));
    let state = step.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                match (at, state.load(Relaxed)) {
                    (Point::BeforeHeadScan, 0)
                        if catalog.pending_sweep_deletes(ident, "manifest")? > 0 =>
                    {
                        if unreadable {
                            fs::create_dir(&path)?;
                        } else {
                            fs::write(&path, &head)?;
                        }
                        fs::write(&lost, &bytes)?;
                        state.store(1, Relaxed);
                    }
                    (Point::BarrierAcknowledged, 1) => state.store(2, Relaxed),
                    _ => {}
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert_eq!(step.load(Relaxed), 2, "{told}");
    assert!(result.is_err(), "{told}");
    assert_eq!(credited(&backup, pack)?, 0, "{told}");
    assert!(backup.catalog()?.any_prune_loss()?);
    Ok(())
}

#[tokio::test]
async fn first_barrier_refusal_excludes_the_second_probe() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let (pack, bytes, _, _) = missing(&backup).await?;
    let catalog = backup.catalog()?;
    catalog.advance_prune_barrier(id_at(&backup, 1)?, catalog.catalog_generation()? + 1)?;
    let disk = disk_at(&backup, 0)?.to_owned();
    let away = disk.with_extension("away");
    let lost = pack_path(&disk, pack)?;
    let rounds = Arc::new(AtomicUsize::new(0));
    let count = rounds.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                match at {
                    Point::BeforeCleanup => fs::rename(&disk, &away)?,
                    Point::BarrierAcknowledged if count.fetch_add(1, Relaxed) == 0 => {
                        fs::rename(&away, &disk)?;
                        fs::write(&lost, &bytes)?;
                    }
                    _ => {}
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert_eq!(rounds.load(Relaxed), 2, "{told}");
    assert!(result.is_err(), "{told}");
    assert_eq!(credited(&backup, pack)?, 0, "{told}");
    assert!(catalog.any_prune_loss()?);
    Ok(())
}
