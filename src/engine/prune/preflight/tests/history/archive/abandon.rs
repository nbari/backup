use super::*;

#[tokio::test]
async fn abandon_checks_each_started_key_only_name_and_releases_the_batch() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let mut keys = Vec::new();
    let mut names = Vec::new();
    for bytes in [b"original".as_slice(), b"replacement", b"hidden", b"gone"] {
        keys.push(ObjectKey::CatalogPiece(BlobDigest::of(bytes)));
        names.push(piece(&fx, bytes)?);
    }
    let attempt = db.record_archival_deletes(dest.id, ident, &keys, 0)?;
    db.start_delete_page(&db.delete_intents_name_page(ident, None, 10)?)?;
    let [original, replacement, hidden, gone] = names.as_slice() else {
        anyhow::bail!("fixture names")
    };
    shared().0.state().objects.remove(gone);
    let checked = Arc::new(Mutex::new(Vec::new()));
    let observed = checked.clone();
    let listed = names.clone();
    let mut incomplete = true;
    let bad = serve(&fx, move |r, state| {
        if r.method == "DELETE" && listed.contains(&r.key) {
            observed.lock().ok()?.push(format!("DELETE {}", r.key));
        }
        if !r.query.contains_key("versions") {
            return None;
        }
        let name = r.query.get("prefix")?;
        let index = listed.iter().position(|n| n == name)?;
        observed.lock().ok()?.push(name.clone());
        let current = current(state, name);
        Some(match index {
            0 => page(name, &current.replace("original", "null")),
            1 if incomplete => {
                incomplete = false;
                Reply::new(200).body("<ListVersionsResult>").into()
            }
            2 => page(name, &marker(name, "deleted", true)),
            _ => page(name, &current),
        })
    });
    clean(&fx, 0).await?;
    // Start counting after admission. Each full fence reads versioning once.
    let reads = Arc::new(AtomicUsize::new(0));
    let seen = reads.clone();
    let signer = format!("admin-{}", fx.prefix);
    let first = pass(
        &fx,
        |_| {
            shared().0.add_hook(move |r, _| {
                if r.query.contains_key("versioning") && signed_by(r, &signer) {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
                None
            });
        },
        ActionAt::Abandon(attempt),
        clock(1),
    )
    .await;
    // One batch fence and one after each of three complete listings.
    assert_eq!(reads.load(Ordering::Relaxed), 4);
    let left = pending(&fx)?;
    let store = open_store(&dest, &fx.namespace, None)?;
    assert!(
        first.is_err()
            && matches!(left.as_slice(), [r] if r.attempt == attempt
                && r.wait == Some(DeleteWait::ModeChanged) && store.object_name(&r.key) == *replacement),
        "{left:?}"
    );
    pass(&fx, |_| {}, ActionAt::Abandon(attempt), clock(2)).await?;
    let cancelled: i64 = rusqlite::Connection::open(db.db_path())?.query_row(
        "SELECT count(*) FROM DeleteIntents WHERE ident = ?1 AND attempt = ?2
         AND state = 'cancelled' AND NOT active AND NOT confirmed",
        (ident, attempt),
        |r| r.get(0),
    )?;
    let mut expected = vec![original, replacement, replacement, hidden, gone];
    expected.sort_unstable();
    let mut traffic = checked.lock().map_err(|_| anyhow::anyhow!("traffic"))?;
    traffic.sort_unstable();
    assert!(
        cancelled == 4 && traffic.iter().eq(expected) && bad.load(Ordering::Relaxed) == 0,
        "{cancelled}, {traffic:?}"
    );
    Ok(())
}

/// Giving up an attempt needs the writer file: the words make a missing one
/// again, and without them the refusal says so and gives up nothing.
#[tokio::test]
async fn abandon_restores_a_missing_writer_from_the_words() -> Result<()> {
    use crate::engine::prune::{self, RepackLimits, Request, Retention};

    let fx = retired().await?;
    let admin = fx.admin()?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let key = ObjectKey::CatalogPiece(BlobDigest::of(b"given up"));
    let attempt = db.record_archival_deletes(dest.id, ident, &[key], 0)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    let sent = db.delete_attempt(ident, attempt)?;
    db.park_delete(&sent, DeleteWait::ModeChanged, "key-only")?;
    let path = db.format1_key_path();
    let kept = fs::read(&path)?;
    fs::remove_file(&path)?;
    let bad = serve(&fx, |_, _| None);
    let policy = Retention::default();
    let request = Request {
        config: &fx.config,
        name: "t",
        admin: Some(&admin),
        deep: false,
        allow_large: None,
        limits: RepackLimits::default(),
        policy: &policy,
    };
    let abandon = async |words: Option<Zeroizing<String>>| {
        let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
        let ask = || words.context("no terminal");
        Box::pin(prune::abandon(
            &request,
            lock,
            [dest.id, attempt],
            ask,
            |_| Ok(()),
        ))
        .await
    };
    let told = abandon(None).await.err().context("went on without words")?;
    let told = format!("{told:#}");
    assert!(
        told.contains("is missing") && told.contains("no terminal"),
        "{told}"
    );
    assert!(!path.exists());
    assert_eq!(pending(&fx)?.len(), 1);

    abandon(Some(Zeroizing::new(fx.phrase.clone()))).await?;
    assert!(fs::read(&path)? == kept, "another writer was restored");
    assert!(pending(&fx)?.is_empty());
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn binding_releases_unsent_head_and_only_parks_started_batch_members() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let tip = dest.heads.floor.context("tip")?.0;
    let head = db.record_archival_deletes(
        dest.id,
        ident,
        &[ObjectKey::Format1Head(
            crate::engine::prune::testing::name(&db, tip)?.into(),
        )],
        0,
    )?;
    let unsent = piece(&fx, b"unsent")?;
    let keys = [
        ObjectKey::CatalogPiece(BlobDigest::of(b"unsent")),
        ObjectKey::CatalogPiece(BlobDigest::of(b"started")),
    ];
    let batch = db.record_archival_deletes(dest.id, ident, &keys, 0)?;
    let started = db
        .delete_attempt_rows(ident, batch)?
        .into_iter()
        .find(|r| r.key == keys[1])
        .context("started piece")?;
    db.start_delete_page(std::slice::from_ref(&started))?;
    let bad = serve(&fx, |_, _| None);

    let report = clean(&fx, 0).await?;
    let inactive = db.delete_intents_page(ident, "pending", false, 0, 1000)?;
    let left = pending(&fx)?;
    assert!(
        inactive.iter().any(|r| r.attempt == head && !r.started)
            && inactive.iter().any(|r| r.attempt == batch && !r.started)
            && matches!(left.as_slice(), [r] if r.receipt == started.receipt
                && r.started && r.wait == Some(DeleteWait::ModeChanged))
            && !shared().0.state().objects.contains_key(&unsent)
            && retiring(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{report:?}, {left:?}"
    );
    Ok(())
}

#[tokio::test]
async fn abandon_releases_all_unsent_names_of_one_mode_changed_attempt() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let keys = (0..1000_u32)
        .map(|i| ObjectKey::CatalogPiece(BlobDigest::of(&i.to_be_bytes())))
        .collect::<Vec<_>>();
    let attempt = db.record_archival_deletes(dest.id, ident, &keys, 0)?;
    let other = ObjectKey::CatalogPiece(BlobDigest::of(b"other attempt"));
    let keep = db.record_archival_deletes(dest.id, ident, &[other], 0)?;
    let bad = serve(&fx, |_, _| None);
    // Exercise abandon on already parked receipts. A new cleanup would
    // now release unsent key-only rows before reaching any family.
    rusqlite::Connection::open(db.db_path())?.execute(
        "UPDATE DeleteIntents SET wait_kind = 'mode-changed'
         WHERE ident = ?1 AND attempt IN (?2, ?3)",
        (ident, attempt, keep),
    )?;
    let result = pass(&fx, |_| {}, ActionAt::Abandon(attempt), clock(1)).await;
    assert!(
        result.is_ok()
            && matches!(pending(&fx)?.as_slice(), [r] if r.attempt == keep)
            && bad.load(Ordering::Relaxed) == 0,
        "{:?}",
        result.err()
    );
    Ok(())
}
