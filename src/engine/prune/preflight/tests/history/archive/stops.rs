use super::*;

fn loose_manifest(store: &Store) {
    let bytes = b"loose manifest";
    let name = store.object_name(&ObjectKey::CatalogManifest(BlobDigest::of(bytes)));
    shared().0.state().objects.insert(name, bytes.to_vec());
}

fn retiring_totals(db: &rusqlite::Connection, dest: i64) -> Result<(u64, u64)> {
    let (packs, bytes): (i64, i64) = db.query_row(
        "SELECT count(*), sum(len) FROM PackCopies JOIN Packs USING(pack_id)
         WHERE dest_id=? AND state='retiring'",
        [dest],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((u64::try_from(packs)?, u64::try_from(bytes)?))
}

async fn interrupted(
    point: fn(&'static str) -> Point,
    started: bool,
    confirmed: bool,
) -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    stopped(&fx, false).await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let path = fx.config.join("t.db");
    let db = rusqlite::Connection::open(&path)?;
    let sends = Arc::new(Mutex::new(Vec::new()));
    let seen = sends.clone();
    let bad = serve(&fx, move |r, _| {
        if r.method == "DELETE" {
            seen.lock().ok()?.push(r.key.clone());
        }
        None
    });
    let mut receipts = Vec::new();
    // Each previous family's restart is also the next family's first
    // dispatch. Leave one loose object of each catalog family for it.
    piece(&fx, b"loose piece")?;
    loose_manifest(&store);
    for family in ["head", "manifest", "piece", "pack"] {
        let stop = point(family);
        let report = HOOK
            .scope(
                Box::new(move |p| {
                    ensure!(p != stop, "interrupted at {p:?}");
                    Ok(())
                }),
                clean(&fx, 0),
            )
            .await?;
        let rows = pending(&fx)?;
        let [row] = rows.as_slice() else {
            anyhow::bail!("missed {stop:?}: {report:?}, {rows:?}");
        };
        let name = store.object_name(&row.key);
        let retirement: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM PackCopies c JOIN DestinationState d USING(dest_id)
                JOIN Packs p USING(pack_id) JOIN PackEntries e USING(pack_id)
                WHERE d.dest_id=?1 AND c.state='retiring' AND d.prune_barrier_gen>=c.retired_gen)",
            [dest.id],
            |r| r.get(0),
        )?;
        let journal = SqliteCatalog::open(&path)?;
        journal.record_archival_deletes(
            dest.id,
            ident,
            std::slice::from_ref(&row.key),
            row.barrier,
        )?;
        let same = journal.delete_attempt(ident, row.attempt)?;
        assert!(
            report.reasons.iter().any(|s| s.contains("interrupted"))
                && name.contains(&format!("{family}s/"))
                && retirement
                && (row.started, row.confirmed) == (started, confirmed)
                && row.mode.version() == Some(ID)
                && row.receipt == same.receipt
                && shared().0.state().objects.contains_key(&name) != started,
            "{stop:?}: {report:?}, {row:?}"
        );
        receipts.push((row.receipt, name));
    }
    let expected = retiring_totals(&db, dest.id)?;
    let last = clean(&fx, 1).await?;
    assert_eq!((last.packs, last.bytes), expected);
    let settled = fx
        .catalog()?
        .delete_intents_page(ident, "settled", true, 0, 1000)?;
    let cleared: bool = db.query_row(
        "SELECT prune_barrier_gen=0 FROM DestinationState WHERE dest_id=?",
        [dest.id],
        |r| r.get(0),
    )?;
    {
        let log = sends.lock().map_err(|_| anyhow::anyhow!("traffic"))?;
        let state = objects(&shared().0, &fx.prefix);
        assert!(
            cleared
                && last.settled == 0
                && last.reasons.is_empty()
                && pending(&fx)?.is_empty()
                && bad.load(Ordering::Relaxed) == 0
                && receipts.iter().all(|(receipt, name)| {
                    settled.iter().any(|r| {
                        r.receipt == *receipt
                            && r.confirmed
                            && r.started
                            && r.mode.version() == Some(ID)
                    }) && log.iter().filter(|sent| *sent == name).count() == 1
                        && !state.contains_key(name)
                }),
            "{last:?}, {log:?}"
        );
    }
    Box::pin(fx.recover_since(&fx.target, "after-restart", 3)).await
}

#[tokio::test]
async fn bound_before_dispatch_resumes_every_family() -> Result<()> {
    interrupted(Point::Bound, false, false).await
}

#[tokio::test]
async fn sent_before_confirmation_resumes_every_family() -> Result<()> {
    interrupted(Point::Sent, true, false).await
}

#[tokio::test]
async fn confirmed_before_settlement_resumes_every_family() -> Result<()> {
    interrupted(Point::Confirmed, true, true).await
}
