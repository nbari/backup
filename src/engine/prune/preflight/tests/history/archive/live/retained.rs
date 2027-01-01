use super::*;
use crate::engine::{
    recover::{CONFIRMED, Recovery, Selection},
    restore::{RestoreOptions, restore, select},
    testing::set_destinations,
};
use crate::format1::{text::CatalogCode, tree::Generation};
use std::sync::atomic::AtomicU64;

#[tokio::test]
#[ignore = "count requests for one prune after a daily run"]
async fn daily_prune_requests() -> Result<()> {
    for n in [10_u64, 20, 40] {
        let fx = Fixture::new()?;
        for _ in 1..n {
            fx.run().await?;
        }
        let bad = serve(&fx, |r, _| {
            r.query
                .contains_key("retention")
                .then(|| dated(8_640_000).into())
        });
        let (code, doc) = command(&fx, 0, &[]).await?;
        assert_eq!(code, 0, "{doc}");
        assert_eq!(site(&doc)["timed"], n - 3);
        fs::write(&fx.file, b"second")?;
        fx.run().await?;
        let heads = objects(
            &shared().0,
            &format!("{}/{}/heads/", fx.prefix, fx.namespace),
        );
        assert_eq!(u64::try_from(heads.len())?, n);
        let counts = Arc::new(Mutex::new(BTreeMap::<&str, u64>::new()));
        let log = counts.clone();
        let signer = format!("admin-{}", fx.prefix);
        shared().0.add_hook(move |r, _| {
            if signed_by(r, &signer) {
                let kind = match r.method.as_str() {
                    "GET" if r.query.contains_key("prefix") || r.query.contains_key("uploads") => {
                        "list"
                    }
                    "GET"
                        if r.query.contains_key("retention")
                            || r.query.contains_key("legal-hold") =>
                    {
                        "locks"
                    }
                    "GET" if r.key.contains("/heads/") => "heads",
                    "GET" if r.key.contains("/catalog-manifests/") => "manifests",
                    "GET" if r.key.contains("/catalog-pieces/") => "pieces",
                    "HEAD" => "HEAD",
                    "PUT" => "PUT",
                    "DELETE" => "DELETE",
                    _ => "other",
                };
                *log.lock().ok()?.entry(kind).or_default() += 1;
            }
            None
        });
        let (code, doc) = command(
            &fx,
            86400,
            &["--keep-last", "1", "--allow-large", &(n - 1).to_string()],
        )
        .await?;
        assert_eq!(code, 0, "{doc}");
        assert_eq!(fx.catalog()?.status()?.completed, 1);
        assert_eq!(bad.load(Ordering::Relaxed), 0);
        println!("MEASURE {n} {counts:?}");
    }
    Ok(())
}

#[tokio::test]
async fn script_needs_founder_words_once() -> Result<()> {
    let fx = r2::sweep::recovered_from_the_disk("mock").await?;
    let bad = serve(&fx, |_, _| None);
    let (code, doc) = command(&fx, 0, &[]).await?;
    assert_eq!(code, 1, "{doc}");
    assert!(
        doc.to_string().contains("After a recovery by the founder"),
        "{doc}"
    );
    assert!(doc.to_string().contains("24 recovery words"), "{doc}");
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    let (result, summary, asked) = crate::engine::prune::live::CLOCK
        .scope(clock(1), r2::sweep::prune_with_words(&fx, Some(&admin), 0))
        .await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert!(asked);
    let (code, doc) = command(&fx, 2, &[]).await?;
    assert_eq!(code, 0, "{doc}");
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn status_json_waits_for_both_witnesses() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let stop = |point| {
        ensure!(point != Point::BarrierAcknowledged, "one witness");
        Ok(())
    };
    let (result, _) = HOOK.scope(Box::new(stop), fx.prune(None, 1)).await?;
    assert!(result.is_err_and(|e| e.to_string().contains("one witness")));
    let report = crate::engine::status::status(&fx.config, "t", i64::try_from(NOW)?, None, None)?;
    let doc: Value = serde_json::from_str(&report.json()?)?;
    let sites = doc
        .get("destinations")
        .and_then(Value::as_array)
        .context("destinations")?;
    assert_eq!(sites.len(), 2);
    for site in sites {
        assert_eq!(
            site.pointer("/catalog/publication_owed"),
            Some(&json!(false)),
            "{doc}"
        );
        assert_eq!(
            site.pointer("/prune/barrier_pending"),
            Some(&json!(true)),
            "{doc}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn denied_pack_get_keeps_both_other_copies() -> Result<()> {
    unreadable_pack(false).await
}

#[tokio::test]
async fn damaged_retirement_keeps_disk_on_replay() -> Result<()> {
    unreadable_pack(true).await
}

async fn unreadable_pack(replay: bool) -> Result<()> {
    let fx = Fixture::new()?;
    if !replay {
        set_destinations(
            &fx.config,
            "t",
            &[
                &fx.disk,
                Path::new(&fx.target),
                &fx.root.path().join("other"),
            ],
        )?;
    }
    fx.run().await?;
    let prefix = format!("{}/{}/packs/", fx.prefix, fx.namespace);
    let pack = objects(&shared().0, &prefix)
        .into_keys()
        .next()
        .context("pack")?;
    let head = fx.head_name(1)?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    if replay {
        stopped(&fx, false).await?;
        *shared()
            .0
            .state()
            .objects
            .get_mut(&pack)
            .context("pack")?
            .last_mut()
            .context("bytes")? ^= 1;
    }
    let refused = Arc::new(AtomicUsize::new(0));
    let count = refused.clone();
    // The bucket refuses the restore reader as well as prune.
    shared().0.add_hook(move |r, _| {
        if !replay && r.method == "GET" && r.key == pack {
            count.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    let bad = serve(&fx, move |r, _| {
        (r.key == head && r.query.contains_key("retention")).then(|| dated(100).into())
    });
    let (code, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    assert_eq!(code, 0, "{doc}");
    assert!(replay || refused.load(Ordering::Relaxed) > 0);
    let remote = remote(&fx)?.id;
    assert_eq!(
        retiring(&fx)?
            .iter()
            .filter(|(id, _)| *id != remote)
            .count(),
        if replay { 1 } else { 2 },
        "{doc}"
    );
    let config = recover_exact(&fx, 1).await?;
    restore_version(&fx, config.path(), 1, b"first").await?;
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn cancelled_ancestor_rebuilds_missing_manifest() -> Result<()> {
    late_head(false, false).await
}

#[tokio::test]
async fn late_head_blocks_disk_delete() -> Result<()> {
    late_head(true, false).await
}

#[tokio::test]
async fn late_head_blocks_disk_replay() -> Result<()> {
    late_head(true, true).await
}

fn cancel_third(db: &rusqlite::Connection, dest: i64) -> Result<()> {
    // Keep the sent attempt and its pieces, but only the disk acknowledged it.
    db.execute(
        "INSERT INTO Format1PublicationPieces
        SELECT dest_id,3,hash,len,0 FROM CatalogObjects WHERE dest_id=? AND kind='piece'
        AND first_gen<=3 AND last_gen>=3",
        [dest],
    )?;
    assert_eq!(db.execute("UPDATE Format1PublicationHeads SET state='cancelled',sent=1,
        (manifest_hash,manifest_len)=(SELECT hash,len FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest' AND first_gen=3)
        WHERE dest_id=?1 AND gen=3",[dest])?,1);
    db.execute(
        "DELETE FROM CatalogObjects WHERE dest_id=? AND kind='manifest' AND first_gen=3",
        [dest],
    )?;
    Ok(())
}

#[tokio::test]
async fn cancelled_ancestor_after_stopped_plain_delete() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    fx.run().await?;
    fx.run().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let catalog = SqliteCatalog::open(fx.catalog()?.db_path())?;
    let db = rusqlite::Connection::open(catalog.db_path())?;
    cancel_third(&db, dest.id)?;
    let name = fx.head_name(3)?;
    let key = ObjectKey::Format1Head(crate::engine::prune::testing::name(&catalog, 3)?.into());
    let wire = shared()
        .0
        .state()
        .objects
        .get(&name)
        .context("head")?
        .clone();
    catalog.record_head_deletes(dest.id, ident, &[(key, wire)], 4)?;
    let page = catalog.delete_intents_page(ident, "pending", true, 0, 1)?;
    assert_eq!(page.len(), 1);
    catalog.start_delete_page(&page)?;
    for _ in 0..2 {
        let (result, summary) = fx.prune(None, 0).await?;
        result.with_context(|| format!("{summary:?}"))?;
        assert!(!shared().0.state().objects.contains_key(&name));
        assert_eq!(catalog.pending_head_deletes(ident)?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn conflicting_cancelled_manifest_is_refused() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    fx.run().await?;
    fx.run().await?;
    let dest = remote(&fx)?;
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    cancel_third(&db, dest.id)?;
    db.execute(
        "UPDATE Format1PublicationHeads SET manifest_hash=zeroblob(32) WHERE dest_id=? AND gen=3",
        [dest.id],
    )?;
    let name = fx.head_name(3)?;
    let (result, report) = fx.prune(None, 0).await?;
    assert!(result.is_err(), "conflicting receipt accepted: {report:?}");
    assert!(shared().0.state().objects.contains_key(&name));
    assert!(!fx.catalog()?.prune_manifest_recorded(dest.id, 3)?);
    Ok(())
}

async fn late_head(late: bool, replay: bool) -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.run().await?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    set_destinations(&fx.config, "t", &[&fx.disk, Path::new(&fx.target)])?;
    fx.run().await?;
    fx.run().await?;
    let name = fx.head_name(3)?;
    let before = recover_exact(&fx, 3).await?;
    restore_version(&fx, before.path(), 1, b"first").await?;
    let dest = remote(&fx)?;
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    cancel_third(&db, dest.id)?;
    let manifest: String = db.query_one(
        "SELECT lower(hex(manifest_hash)) FROM Format1PublicationHeads WHERE dest_id=? AND gen=3",
        [dest.id],
        |row| row.get(0),
    )?;
    let opens = Arc::new(AtomicUsize::new(0));
    let count = opens.clone();
    let head = name.clone();
    let bad = serve(&fx, move |r, _| {
        if r.method == "GET" && r.key.ends_with(&manifest) && r.query.is_empty() {
            count.fetch_add(1, Ordering::Relaxed);
        }
        (r.key == head && r.query.contains_key("retention")).then(|| dated(100).into())
    });
    let wire = Mutex::new(if late {
        Some(shared().0.state().objects.remove(&name).context("head")?)
    } else {
        None
    });
    if replay {
        stopped(&fx, false).await?;
        let catalog = SqliteCatalog::open(fx.catalog()?.db_path())?;
        let disk = catalog.destinations()?.into_iter().next().context("disk")?;
        let (pack, barrier) = transitions::retiring_pack(&db, &disk)?;
        catalog.record_archival_deletes(
            disk.id,
            disk.ident.context("marker")?,
            &[pack],
            barrier,
        )?;
    }
    let hook = move |point| {
        if point == Point::AfterHeads
            && let Some(bytes) = wire.lock().map_err(|_| anyhow::anyhow!("head"))?.take()
        {
            shared().0.state().objects.insert(name.clone(), bytes);
        }
        Ok(())
    };
    let (code, doc) = HOOK
        .scope(Box::new(hook), command(&fx, 1, &["--keep-last", "1"]))
        .await?;
    if late {
        assert_eq!(
            doc.pointer("/summary/destinations/0/packs"),
            Some(&json!(0)),
            "{doc}"
        );
        assert_eq!(code, 1, "{doc}");
        let kept = recover_exact(&fx, 3).await?;
        restore_version(&fx, kept.path(), 1, b"first").await?;
        let (code, doc) = command(&fx, 2, &[]).await?;
        assert_eq!(code, 0, "{doc}");
    } else {
        assert_eq!(code, 0, "{doc}");
    }
    assert_eq!(
        opens.load(Ordering::Relaxed),
        1,
        "locked ancestor opened twice"
    );
    assert!(fx.catalog()?.prune_manifest_recorded(dest.id, 3)?);
    let after = recover_exact(&fx, 3).await?;
    restore_version(&fx, after.path(), 1, b"first").await?;
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn dated_head_is_opened_once_on_retry() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let name = fx.head_name(1)?;
    let hash:String=rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one(
        "SELECT lower(hex(hash)) FROM CatalogObjects WHERE kind='manifest' AND dest_id=? AND first_gen=1",
        [remote(&fx)?.id],|r|r.get(0))?;
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let bad = serve(&fx, move |r, _| {
        if r.method == "GET" && r.key.ends_with(&hash) && r.query.is_empty() {
            count.fetch_add(1, Ordering::Relaxed);
        }
        (r.key == name && r.query.contains_key("retention")).then(|| dated(100).into())
    });
    for delta in [0, 1] {
        let (code, doc) = command(&fx, delta, &[]).await?;
        assert_eq!(code, 0, "{doc}");
        assert_eq!(reads.swap(0, Ordering::Relaxed), 1, "day {delta}");
    }
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn mixed_pack_survives_twelve_daily_prunes() -> Result<()> {
    // The daily runs and exact restores revisit the same signed heads.
    // Each prune still has its own independent scratch and proof.
    crate::format1::sign::with_signature_cache(Box::pin(rolling(12, 3))).await
}

#[tokio::test]
#[ignore = "forty days with a week of retention"]
async fn mixed_pack_survives_forty_daily_prunes() -> Result<()> {
    rolling(40, 7).await
}

#[tokio::test]
#[ignore = "forty days with a month of retention"]
async fn mixed_pack_survives_forty_daily_prunes_long_lock() -> Result<()> {
    rolling(40, 30).await
}

async fn rolling(days: u64, lock: u64) -> Result<()> {
    let started = std::time::Instant::now();
    let fx = Fixture::new()?;
    let stable = fx.file.with_file_name("stable");
    fs::write(&stable, b"unchanged")?;
    let day = Arc::new(AtomicU64::new(0));
    let today = day.clone();
    let expiry = Arc::new(Mutex::new(BTreeMap::new()));
    let dates = expiry.clone();
    let bad = serve(&fx, move |r, state| {
        let now = today.load(Ordering::Relaxed);
        // Leave the unrelated sweep of aged manifests and pieces to the
        // long runs. Heads and packs still expire on their original dates.
        if days == 12
            && r.query
                .get("prefix")
                .is_some_and(|p| p.contains("/catalog-"))
        {
            let stamp = jiff::Timestamp::try_from(clock(now * 86400)()).ok()?;
            return listed_at(r, state, &stamp.to_string());
        }
        let mut dates = dates.lock().ok()?;
        if r.query.contains_key("retention") {
            let until = dates.entry(r.key.clone()).or_insert(now + lock);
            return Some(dated(*until * 86400).into());
        }
        if r.method == "DELETE" && dates.get(&r.key).is_some_and(|until| *until > now) {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    let stamp = |n: u64| -> Result<()> {
        let names = objects(&shared().0, &fx.prefix);
        let mut dates = expiry.lock().map_err(|_| anyhow::anyhow!("dates"))?;
        dates.retain(|name, _| names.contains_key(name));
        for name in names.into_keys() {
            dates.entry(name).or_insert(n + lock);
        }
        Ok(())
    };
    let prefix = format!("{}/{}/packs/", fx.prefix, fx.namespace);
    let mut mixed = String::new();
    for n in 0..days {
        day.store(n, Ordering::Relaxed);
        fs::write(&fx.file, n.to_le_bytes())?;
        // Each of these changes on another day. What does not change then
        // moves to a new pack again and again, within the time of one lock.
        for (at, name) in (0_u64..).zip(["a", "b", "c", "d"]) {
            if n == 0 || n % 4 == at {
                fs::write(fx.file.with_file_name(name), format!("{name} {n}"))?;
            }
        }
        fx.run().await?;
        if n == 0 {
            let count: i64 = rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one(
                "SELECT count(*) FROM Packs",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count, 1, "not a mixed pack");
            mixed = objects(&shared().0, &prefix)
                .into_keys()
                .next()
                .context("mixed pack")?;
        }
        stamp(n)?;
        let (code, doc) = command(
            &fx,
            n * 86400,
            &["--keep-last", "1", "--min-dead-percent", "1"],
        )
        .await?;
        stamp(n)?;
        assert_eq!(code, 0, "day {n}: {doc}");
        assert_eq!(fx.catalog()?.status()?.completed, 1, "day {n}: {doc}");
        if n == 1 {
            assert!(!retiring(&fx)?.is_empty(), "mixed pack not retired");
        }
        check_pack_window(&fx, &mixed, n, lock)?;
        println!("lock {lock} day {n} {:?}", started.elapsed());
    }
    check_restores(&fx).await?;
    println!("lock {lock} restored in {:?}", started.elapsed());
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

fn disk_names(fx: &Fixture, family: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for shard in fs::read_dir(fx.disk.join(fx.namespace.as_str()).join(family))? {
        for file in fs::read_dir(shard?.path())? {
            let entry = file?;
            let path = entry.path();
            names.insert(format!(
                "{}/{}",
                fx.prefix,
                path.strip_prefix(&fx.disk)?.to_str().context("object")?
            ));
        }
    }
    Ok(names)
}

fn check_pack_window(fx: &Fixture, mixed: &str, day: u64, lock: u64) -> Result<()> {
    let prefix = format!("{}/{}/packs/", fx.prefix, fx.namespace);
    let bucket = objects(&shared().0, &prefix)
        .into_keys()
        .collect::<BTreeSet<_>>();
    for packs in [bucket, disk_names(fx, "packs")?] {
        assert!(
            u64::try_from(packs.len())? <= 2 * (lock + 2),
            "day {day}: {} packs",
            packs.len()
        );
        if day < lock {
            assert!(packs.contains(mixed), "mixed pack freed early on day {day}");
        } else if day > lock + 1 {
            assert!(
                !packs.contains(mixed),
                "mixed pack still pinned on day {day}"
            );
        }
    }
    Ok(())
}

async fn check_restores(fx: &Fixture) -> Result<()> {
    use futures::TryStreamExt as _;

    let heads = objects(
        &shared().0,
        &format!("{}/{}/heads/", fx.prefix, fx.namespace),
    );
    assert!(heads.len() > 2);
    let disk = disk_names(fx, "heads")?;
    assert_eq!(disk.len(), 2);
    let target = fx.disk.to_str().context("disk destination")?;
    let selections = heads
        .keys()
        .map(|name| (name, fx.target.as_str()))
        .chain(disk.iter().map(|name| (name, target)));
    // Each selection uses a private catalog and restore directory.
    futures::stream::iter(selections.map(Ok))
        .try_for_each_concurrent(4, |(name, target)| async move {
            let generation = name.rsplit('/').next().context("head")?.parse()?;
            let config = recover_from(fx, generation, target).await?;
            let db = rusqlite::Connection::open(config.path().join("t.db"))?;
            let mut versions =
                db.prepare("SELECT version_id FROM Versions WHERE completed_at IS NOT NULL")?;
            for row in versions.query_map([], |r| r.get::<_, i64>(0))? {
                let version = row?;
                restore_version(fx, config.path(), version, &(version - 1).to_le_bytes()).await?;
            }
            Ok(())
        })
        .await
}

async fn recover_exact(fx: &Fixture, generation: u64) -> Result<tempfile::TempDir> {
    recover_from(fx, generation, &fx.target).await
}

pub(super) async fn recover_from(
    fx: &Fixture,
    generation: u64,
    target: &str,
) -> Result<tempfile::TempDir> {
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let commitment: [u8; 32] = db.query_one(
        "SELECT image_commitment FROM Format1Publications WHERE gen=?",
        [i64::try_from(generation)?],
        |r| r.get(0),
    )?;
    let selection = Selection {
        exactly: Some(CatalogCode::new(Generation::new(generation)?, &commitment)?),
        ..Selection::default()
    };
    let config = crate::engine::testing::temp_config_in(fx.root.path())?;
    Box::pin(Recovery::begin(config.path(), "t")?.recover(
        target,
        selection,
        || Ok(Zeroizing::new(fx.phrase.clone())),
        CONFIRMED,
    ))
    .await?;
    Ok(config)
}

pub(super) async fn restore_version(
    fx: &Fixture,
    config: &Path,
    version: i64,
    expected: &[u8],
) -> Result<()> {
    let output = tempfile::tempdir_in(fx.root.path())?;
    let selected = select(config, "t", None, Some(version))?.context("version")?;
    let report = Box::pin(restore(
        selected,
        crate::engine::recipients::parse_phrase(&fx.phrase)?,
        &RestoreOptions {
            into: output.path().to_owned(),
            overwrite: false,
            wider_modes: false,
            temp_dir: None,
        },
    ))
    .await?;
    assert!(report.is_complete(), "version {version}: {report:?}");
    assert_eq!(
        fs::read(output.path().join(fx.file.strip_prefix("/")?))?,
        expected
    );
    let stable = fx.file.with_file_name("stable");
    if stable.exists() {
        assert_eq!(
            fs::read(output.path().join(stable.strip_prefix("/")?))?,
            b"unchanged"
        );
    }
    Ok(())
}

#[tokio::test]
async fn locked_head_needs_disk_only_version() -> Result<()> {
    disk_only(DiskCopy::Counted).await
}

#[tokio::test]
async fn locked_head_needs_disk_only_version_on_replay() -> Result<()> {
    disk_only(DiskCopy::Journaled).await
}

#[tokio::test]
async fn locked_head_needs_disk_only_version_in_an_orphan() -> Result<()> {
    disk_only(DiskCopy::Orphan).await
}

enum DiskCopy {
    Counted,
    Journaled,
    Orphan,
}

async fn disk_only(copy: DiskCopy) -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.run().await?;
    let hash = rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one(
        "SELECT hash FROM Packs",
        [],
        |r| r.get(0),
    )?;
    let hash = crate::storage::PackHash::from_bytes(hash);
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    set_destinations(&fx.config, "t", &[&fx.disk, Path::new(&fx.target)])?;
    fx.run().await?;
    let head = fx.head_name(3)?;
    let bad = serve(&fx, move |r, _| {
        (r.key == head && r.query.contains_key("retention")).then(|| dated(100).into())
    });
    let before = recover_exact(&fx, 3).await?;
    restore_version(&fx, before.path(), 1, b"first")
        .await
        .context("before prune")?;
    if matches!(copy, DiskCopy::Orphan) {
        let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
        let disk = db.destinations()?.into_iter().next().context("disk")?;
        db.record_pack_lost(hash, disk.id)?;
    }
    if matches!(copy, DiskCopy::Journaled) {
        stopped(&fx, false).await?;
        let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
        let disk = db.destinations()?.into_iter().next().context("disk")?;
        let (pack, barrier) =
            transitions::retiring_pack(&rusqlite::Connection::open(db.db_path())?, &disk)?;
        assert!(matches!(pack,ObjectKey::Pack(h,_) if h==hash));
        db.record_archival_deletes(disk.id, disk.ident.context("marker")?, &[pack], barrier)?;
        let stopped = recover_exact(&fx, 3).await?;
        restore_version(&fx, stopped.path(), 1, b"first")
            .await
            .context("at disk intent")?;
    }
    let (code, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    assert_eq!(code, 0, "{doc}");
    assert_eq!(fx.catalog()?.status()?.completed, 1);
    assert!(
        retiring(&fx)?
            .iter()
            .any(|(_, name)| *name == hash.to_string())
    );
    let after = recover_exact(&fx, 3).await?;
    restore_version(&fx, after.path(), 1, b"first")
        .await
        .context("after prune")?;
    let (code, doc) = command(&fx, 101, &[]).await?;
    assert_eq!(code, 0, "{doc}");
    assert!(retiring(&fx)?.is_empty(), "{doc}");
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn recovered_ancestor_survives_object_lock_then_expires() -> Result<()> {
    let fx = r2::sweep::recovered_from_the_disk("mock").await?;
    let admin = fx.admin()?;
    let bad = serve(&fx, |r, _| {
        (r.key.ends_with("/00000000000000000003") && r.query.contains_key("retention"))
            .then(|| dated(100).into())
    });
    for delta in [0, 101, 102] {
        let (result, summary, _) = crate::engine::prune::live::CLOCK
            .scope(
                clock(delta),
                r2::sweep::prune_with_words(&fx, Some(&admin), 0),
            )
            .await?;
        result.with_context(|| format!("{summary:?}"))?;
        let names = objects(
            &shared().0,
            &format!("{}/{}/heads/", fx.prefix, fx.namespace),
        );
        assert_eq!(names.len(), if delta == 0 { 3 } else { 2 });
        if delta == 0 {
            assert!(fx.catalog()?.prune_manifest_recorded(remote(&fx)?.id, 3)?);
            restore_head(&fx, 3, b"third").await?;
        }
    }
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}
