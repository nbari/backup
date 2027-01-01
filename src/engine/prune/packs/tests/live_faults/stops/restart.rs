use super::*;

#[tokio::test]
async fn prune_supplies_the_loss_witness_before_selection() -> Result<()> {
    loss_witness(false).await
}

#[tokio::test]
async fn added_disk_needs_a_second_loss_witness() -> Result<()> {
    loss_witness(true).await
}

async fn loss_witness(add: bool) -> Result<()> {
    let backup = Backup::new(&[false])?;
    let pack = backup.seed(&[KEPT]).await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    backup.run().await?;
    fs::remove_file(backup.path(pack)?)?;
    fs::remove_file(backup.src.join("kept"))?;
    let catalog = backup.catalog()?;
    Box::pin(crate::engine::accept_loss::execute(
        &catalog,
        Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?),
        &backup.mnemonic,
        &[],
        &mut Vec::new(),
        |_| Ok(true),
    ))
    .await?;
    if add {
        backup.prune(None, 0).await.0?;
        let extra = backup.cfg.join("extra");
        crate::engine::testing::set_destinations(
            &backup.cfg,
            "t",
            &[disk_at(&backup, 0)?, &extra],
        )?;
        assert_eq!(catalog.prune_witnesses(id_at(&backup, 1)?)?.len(), 1);
    }
    let (result, summary) = backup.prune_in(None, 1, true).await;
    result.with_context(|| format!("{summary:?}"))?;
    assert_eq!(catalog.status()?.completed, 1);
    assert!(catalog.any_prune_loss()?);
    Ok(())
}

#[tokio::test]
async fn only_prune_pays_for_the_second_loss_witness() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let pack = backup.seed(&[KEPT]).await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    fs::remove_file(backup.path(pack)?)?;
    fs::remove_file(backup.src.join("kept"))?;
    let catalog = backup.catalog()?;
    let disk = dest(&catalog)?;
    Box::pin(crate::engine::accept_loss::execute(
        &catalog,
        Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?),
        &backup.mnemonic,
        &[],
        &mut Vec::new(),
        |n| Ok(n == 1),
    ))
    .await?;
    let generation = catalog.catalog_generation()?;
    assert_eq!(catalog.owed_publication(&[disk.id])?, Vec::<i64>::new());
    backup.repair().await?;
    assert_eq!(
        catalog.catalog_generation()?,
        generation,
        "repair published twice"
    );
    let (result, summary) = backup.prune(None, 0).await;
    result.with_context(|| format!("{summary:?}"))?;
    assert_eq!(catalog.catalog_generation()?, generation + 1);
    for head in testing::witnesses(&catalog, disk.id)? {
        let config = backup.recover_at(0, Some(head.generation)).await?;
        assert!(SqliteCatalog::open_to_read(&config.join("t.db"))?.any_prune_loss()?);
    }
    Ok(())
}

#[tokio::test]
async fn unanswered_delete_on_readded_site_leaves_no_write_debt() -> Result<()> {
    use crate::engine::testing::set_destinations;
    let backup = Backup::new(&[true, false])?;
    let hash = backup.seed(&[KEPT]).await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    let db = backup.catalog()?;
    let remote = dest(&db)?;
    let marker = remote.ident.context("marker")?;
    let key = pack_key(&db, hash)?;
    backup.db()?.execute(
        "UPDATE PackCopies SET state='retiring',retired_gen=recorded_gen WHERE dest_id=?",
        [remote.id],
    )?;
    db.record_archival_deletes(remote.id, marker, &[key], 1)?;
    let page = db.delete_intents_page(marker, "pending", true, 0, 1)?;
    db.start_delete_page(&page)?;
    db.note_delete_page(&page, "timeout")?;
    let disk = disk_at(&backup, 1)?;
    set_destinations(&backup.cfg, "t", &[disk])?;
    fs::remove_file(pack_path(disk, hash)?)?;
    db.record_pack_lost(hash, id_at(&backup, 0)?)?;
    fs::remove_file(backup.src.join("kept"))?;
    backup.db()?.execute(
        "INSERT INTO LostChunks(chunk_id,accepted_at,shown_version)
        SELECT chunk_id,1,1 FROM Chunks",
        [],
    )?;
    set_destinations(&backup.cfg, "t", &[disk, Path::new(&remote.target)])?;
    backup.run().await?;
    assert_eq!(credited(&backup, hash)?, 0);
    let writes: i64 = backup
        .db()?
        .query_one("SELECT count(*) FROM WriteIntents", [], |r| r.get(0))?;
    assert_eq!(writes, 0, "veto left a write intent");
    backup.run().await?;
    let report = backup.repair().await?;
    assert_eq!(report.missing, 0, "{:?}", report.troubles);
    assert_eq!(credited(&backup, hash)?, 0);
    backup
        .assert_version(&backup.cfg, 1, &[("kept", KEPT)])
        .await
}

#[tokio::test]
async fn missing_head_answer_is_not_a_permissions_diagnosis() -> Result<()> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    let first = backup.remote_object(0, "heads/1")?;
    mock::shared().0.add_hook(move |r, _| {
        (r.method == "POST" && String::from_utf8_lossy(&r.body).contains(&first))
            .then(|| Reply::new(200).body("<DeleteResult/>").into())
    });
    for _ in 0..2 {
        let (result, summary) = backup.prune(None, 0).await;
        let told = format!("{summary:?}");
        assert!(
            result.is_err() && told.contains("not acknowledged"),
            "{told}"
        );
        assert!(!told.contains("Check delete permissions"), "{told}");
    }
    Ok(())
}

#[tokio::test]
async fn missing_witness_coverage_explains_recovery() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    backup.db()?.execute(
        "DELETE FROM CatalogObjects WHERE kind='manifest' AND first_gen=2",
        [],
    )?;
    let (result, summary) = backup.prune(None, 0).await;
    let told = format!("{result:?} {summary:?}");
    assert!(
        told.contains("CatalogObjects does not cover") && told.contains("verify"),
        "{told}"
    );
    assert_eq!(head_files(&backup, 0)?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn recovered_disk_retries_unrecorded_ancestor() -> Result<()> {
    for failure in [Some("failed fence"), Some("503"), None] {
        recovered_retry(false, failure).await?;
    }
    Ok(())
}

#[tokio::test]
async fn recovered_bucket_retries_unrecorded_ancestor() -> Result<()> {
    for failure in [Some("failed fence"), Some("503"), None] {
        recovered_retry(true, failure).await?;
    }
    Ok(())
}

async fn recovered_retry(bucket: bool, failure: Option<&str>) -> Result<()> {
    let mut backup = Backup::new(&[false, bucket])?;
    backup.history().await?;
    backup.cfg = backup.recover_at(0, None).await?;
    backup.run().await?;
    backup.run().await?;
    let db = backup.catalog()?;
    let dest = db.destinations()?.into_iter().nth(1).context("peer")?;
    let ident = dest.ident.context("marker")?;
    assert!(!db.prune_manifest_recorded(dest.id, 3)?);
    let store = Store::open(
        dest.kind,
        &dest.target,
        &Namespace::format1(&db.backup_id()?),
    )?
    .context("peer store")?;
    let name = head_files(&backup, 0)?
        .into_iter()
        .nth(2)
        .context("ancestor")?;
    let key = ObjectKey::Format1Head(crate::format1::object_name::HeadName::parse(&name)?.into());
    let bytes = store
        .get_whole(&key, crate::format1::head::HEAD_LEN as u64)
        .await?;
    db.record_head_deletes(dest.id, ident, &[(key.clone(), bytes)], 4)?;
    let page = db.delete_intents_page(ident, "pending", true, 0, 1)?;
    if failure != Some("failed fence") {
        db.start_delete_page(&page)?;
    }
    if let Some(reason) = failure {
        db.note_delete_page(&page, reason)?;
    }
    for _ in 0..2 {
        let (result, summary) = backup.prune(None, 0).await;
        result.with_context(|| format!("{failure:?}: {summary:?}"))?;
        assert!(store.head(&key).await?.is_none());
        assert_eq!(db.pending_head_deletes(ident)?, 0);
    }
    Ok(())
}
