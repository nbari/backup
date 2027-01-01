use super::*;

#[tokio::test]
async fn live_prune_resumes_the_original_bound_attempt() -> Result<()> {
    let fx = retired().await?;
    let bad = serve(&fx, |_, _| None);
    HOOK.scope(
        Box::new(|p| {
            ensure!(p != Point::Bound("pack"), "stop after binding");
            Ok(())
        }),
        clean(&fx, 0),
    )
    .await?;
    let row = pending(&fx)?.pop().context("missing bound row")?;
    let key = format!("admin-{}", fx.prefix);
    let admin = fx.config.join(format!("{key}.yml"));
    // An enabled bucket need not have Object Lock. Neither metadata
    // request is available there, even when resuming a bound row.
    shared().0.add_hook(move |r, _| {
        if !signed_by(r, &key) {
            return None;
        }
        if r.query.contains_key("object-lock") {
            return Some(Reply::error(404, "ObjectLockConfigurationNotFoundError").into());
        }
        if r.query.contains_key("versioning") {
            let body = "<VersioningConfiguration><Status>Enabled</Status>\
                <MfaDelete>Disabled</MfaDelete></VersioningConfiguration>";
            return Some(Reply::new(200).body(body).into());
        }
        (r.query.contains_key("retention") || r.query.contains_key("legal-hold"))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    fx.prune(Some(&admin), 0).await?.0?;
    let settled = fx
        .catalog()?
        .delete_intents_page(row.ident, "settled", true, 0, 1000)?;
    assert!(
        settled
            .iter()
            .any(|r| r.receipt == row.receipt && r.started && r.confirmed)
            && retiring(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0
    );
    Ok(())
}

#[tokio::test]
async fn retained_head_and_pinned_manifest_park_without_superseding() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let witness = crate::engine::prune::testing::witnesses(&db, dest.id)?
        .pop()
        .context("older head")?;
    let head = ObjectKey::Format1Head(witness.name.into());
    let manifest = ObjectKey::CatalogManifest(witness.manifest);
    let bad = serve(&fx, |_, _| None);
    for key in [head, manifest] {
        let bound = db.record_version_delete(dest.id, ident, &key, 0, ID)?;
        let report = clean(&fx, 0).await?;
        db.record_archival_deletes(dest.id, ident, std::slice::from_ref(&key), 0)?;
        let row = db.delete_attempt(ident, bound.attempt)?;
        let store = open_store(&dest, &fx.namespace, None)?;
        assert!(
            row.wait == Some(DeleteWait::Proof)
                && row.receipt == bound.receipt
                && !row.started
                && !report.reasons.is_empty()
                && store.head(&key).await?.is_some()
                && bad.load(Ordering::Relaxed) == 0,
            "{report:?}, {row:?}"
        );
        pass(&fx, |_| {}, ActionAt::Abandon(row.attempt), clock(1)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_later_survivor_parks_the_bound_pack_until_both_new_witnesses() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let bad = serve(&fx, |_, _| None);
    HOOK.scope(
        Box::new(|p| {
            ensure!(p != Point::Bound("pack"), "stop after binding");
            Ok(())
        }),
        clean(&fx, 0),
    )
    .await?;
    let row = pending(&fx)?.pop().context("missing pack attempt")?;
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let newer = dest.heads.floor.context("tip")?.0;
    db.execute(
        "UPDATE PackCopies SET recorded_gen = ?1 WHERE dest_id = ?2
        AND state IN ('verified','uploaded')",
        (i64::try_from(newer)?, dest.id),
    )?;
    let report = clean(&fx, 1).await?;
    let parked = fx.catalog()?.delete_attempt(row.ident, row.attempt)?;
    let barrier: i64 = db.query_row(
        "SELECT prune_barrier_gen FROM DestinationState WHERE dest_id = ?",
        [dest.id],
        |r| r.get(0),
    )?;
    assert!(
        parked.receipt == row.receipt
            && parked.wait == Some(DeleteWait::Proof)
            && !parked.started
            && barrier == i64::try_from(newer)?
            && report.packs == 0,
        "{parked:?}, {report:?}"
    );
    pass(&fx, |_| {}, ActionAt::Mark, clock(2)).await?;
    let settled = fx
        .catalog()?
        .delete_intents_page(row.ident, "settled", true, 0, 1000)?;
    assert!(
        settled
            .iter()
            .any(|r| r.receipt == row.receipt && r.started && r.confirmed)
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0
    );
    fx.recover_since(&fx.target, "later-witness", 3).await
}

#[tokio::test]
async fn earlier_r2_locks_and_the_new_mark_both_use_the_history_gate() -> Result<()> {
    use super::super::super::r2;
    let _guard = r2::BUCKET.lock().await;
    r2::answers(|r, s| s.r2_rule(r, |name| !name.contains(".tmp/")));
    let fx = Fixture::with_hosts(&["mock", "cloud"])?;
    fx.run().await?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    fx.live(None).await?;
    fs::write(&fx.file, b"third")?;
    fx.run().await?;
    let loose = piece(&fx, b"only during settlement")?;
    let sends = Arc::new(Mutex::new(Vec::new()));
    let seen = sends.clone();
    let bad = serve(&fx, move |r, _| {
        if r.method == "DELETE" {
            seen.lock().ok()?.push(r.key.clone());
        }
        None
    });
    let admin = fx.admin()?;
    let mut file = fs::OpenOptions::new().append(true).open(&admin)?;
    writeln!(
        file,
        "  cloud:\n    endpoint: https://{}\n    region: auto\n    access_key: ADMIN\n    secret_key: private-secret",
        crate::storage::s3::mock::ACCOUNT
    )?;
    let (result, summary) = fx.prune(Some(&admin), 1).await?;
    result?;
    let sent = sends.lock().map_err(|_| anyhow::anyhow!("traffic"))?;
    let remote = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("S3")?;
    assert!(
        summary.versions == 1
            && summary.retention_pending.is_none()
            && sent.contains(&loose)
            && sent.iter().filter(|k| k.contains("/heads/")).count() == 4
            && remote.heads == 4
            && !sent.iter().any(|k| k.contains("/packs/"))
            && summary.destinations.len() == 3
            && summary
                .destinations
                .iter()
                .all(|at| at.packs == 0 && at.preserved_packs == 2)
            && remote.reasons.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{summary:?}, {sent:?}"
    );
    Ok(())
}

/// The journal alone has the refusal of a versioned delete. It withdraws the
/// credit from the R2 bucket after it, and not from the disk before it.
#[tokio::test]
async fn a_refused_versioned_pack_delete_stops_the_destinations_after_it() -> Result<()> {
    use super::super::super::r2;
    let _guard = r2::BUCKET.lock().await;
    r2::answers(|r, s| s.r2_rule(r, |_| false));
    let fx = Fixture::with_hosts(&["mock", "cloud"])?;
    fx.run().await?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    fx.live(None).await?;
    fs::write(&fx.file, b"third")?;
    fx.run().await?;
    serve(&fx, |r, _| {
        (r.method == "DELETE" && r.key.contains("/packs/"))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let admin = fx.admin()?;
    let mut file = fs::OpenOptions::new().append(true).open(&admin)?;
    writeln!(
        file,
        "  cloud:\n    endpoint: https://{}\n    region: auto\n    access_key: ADMIN\n    secret_key: private-secret",
        crate::storage::s3::mock::ACCOUNT
    )?;
    let (result, summary) = fx.prune(Some(&admin), 1).await?;
    let [disk, versioned, r2] = summary.destinations.as_slice() else {
        anyhow::bail!("three summaries: {summary:?}");
    };
    assert!(
        result.is_err()
            && disk.packs == 1
            && versioned.packs == 0
            && r2.packs == 0
            && r2.deferred_packs == 1
            && r2.reasons.iter().any(|why| why.contains(&versioned.label)),
        "{summary:?}"
    );
    Ok(())
}

pub(super) fn retiring_pack(
    db: &rusqlite::Connection,
    dest: &Destination,
) -> Result<(ObjectKey, i64)> {
    let (hash, len, barrier) = db.query_row(
        "SELECT p.hash,p.len,c.retired_gen FROM Packs p JOIN PackCopies c USING(pack_id)
        WHERE c.dest_id = ? AND c.state='retiring' ORDER BY p.hash LIMIT 1",
        [dest.id],
        |r| Ok((r.get(0)?, u64::from(r.get::<_, u32>(1)?), r.get(2)?)),
    )?;
    let key = ObjectKey::Pack(crate::storage::PackHash::from_bytes(hash), len);
    Ok((key, barrier))
}

#[tokio::test]
async fn dispatched_key_only_pack_with_an_unreachable_barrier_does_not_block_cleanup() -> Result<()>
{
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let (key, _) = retiring_pack(&rusqlite::Connection::open(fx.config.join("t.db"))?, &dest)?;
    let attempt = db.record_archival_deletes(dest.id, ident, &[key], i64::MAX)?;
    db.start_delete_page(&db.delete_intents_name_page(ident, None, 1000)?)?;
    let (result, summary) = fx.prune(None, 0).await?;
    let inactive = db.delete_intents_page(ident, "pending", false, 0, 1000)?;
    assert!(
        result.is_ok()
            && inactive.iter().any(|r| r.attempt == attempt && r.started)
            && db.pending_pack_deletes(ident)? == 0
            && retiring(&fx)?.is_empty(),
        "{inactive:?}, {summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn parked_pack_above_the_barrier_is_not_a_new_candidate() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let (key, _) = retiring_pack(&rusqlite::Connection::open(db.db_path())?, &dest)?;
    let bound = db.record_version_delete(dest.id, ident, &key, i64::MAX, ID)?;
    let bad = serve(&fx, |_, _| None);
    let report = clean(&fx, 0).await?;
    let retry = clean(&fx, 1).await?;
    let rows = pending(&fx)?;
    assert!(
        matches!(rows.as_slice(), [r] if r.receipt == bound.receipt && !r.started
            && r.wait == Some(DeleteWait::Proof))
            && [&report, &retry]
                .iter()
                .all(|s| s.reasons.len() == 1 && s.deferred_packs == 1)
            && bad.load(Ordering::Relaxed) == 0,
        "{rows:?}, {report:?}, {retry:?}"
    );
    Ok(())
}

#[tokio::test]
async fn key_only_never_upgrades_and_abandon_only_cancels_the_attempt() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let (key, barrier) = retiring_pack(&db, &dest)?;
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let attempt =
        catalog.record_archival_deletes(dest.id, ident, std::slice::from_ref(&key), barrier)?;
    catalog.start_delete_page(&catalog.delete_attempt_rows(ident, attempt)?)?;
    let bad = serve(&fx, |_, _| None);
    clean(&fx, 0).await?;
    let parked = fx.catalog()?.delete_attempt(ident, attempt)?;
    pass(&fx, |_| {}, ActionAt::Abandon(attempt), clock(1)).await?;
    let cancelled: bool = db.query_row(
        "SELECT NOT i.active AND i.state='cancelled' AND c.state='retiring' AND d.prune_barrier_gen >= c.retired_gen
         FROM DeleteIntents i JOIN DestinationState d USING(ident) JOIN Packs p USING(hash)
         JOIN PackCopies c USING(pack_id,dest_id) WHERE i.receipt = ?", [parked.receipt], |r| r.get(0))?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let present = store.head(&key).await?.is_some();
    let retry = clean(&fx, 2).await?;
    assert!(
        cancelled
            && present
            && parked.started
            && parked.mode == DeleteMode::KeyOnly
            && parked.wait == Some(DeleteWait::ModeChanged)
            && retry.packs == 1
            && store.head(&key).await?.is_none()
            && bad.load(Ordering::Relaxed) == 0,
        "{parked:?}, {retry:?}"
    );
    Ok(())
}
