use super::*;
use crate::engine::testing::namespace_dir;

fn disk(fx: &Fixture) -> Result<&str> {
    fx.disk.to_str().context("disk")
}

fn head(fx: &Fixture, n: u64) -> Result<PathBuf> {
    Ok(namespace_dir(&fx.disk)?.join(testing::name(&fx.catalog()?, n)?.to_string()))
}

fn first_object(fx: &Fixture, dest: &Destination, kind: &str) -> Result<ObjectKey> {
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let (hash,len) = db.query_one(
        "SELECT hash,len FROM CatalogObjects WHERE dest_id=? AND kind=? AND first_gen=1 AND last_gen=1 LIMIT 1",
        rusqlite::params![dest.id, kind], |r| Ok((r.get(0)?,r.get::<_,i64>(1)?)))?;
    let digest = BlobDigest {
        hash,
        len: u64::try_from(len)?,
    };
    Ok(if kind == "piece" {
        ObjectKey::CatalogPiece(digest)
    } else {
        ObjectKey::CatalogManifest(digest)
    })
}

async fn locked_missing(kind: &str) -> Result<()> {
    let fx = Fixture::new()?;
    fx.run().await?;
    let dest = remote(&fx)?;
    // Give the first catalog a piece neither witness inherits.
    SqliteCatalog::open(&fx.config.join("t.db"))?
        .format1_writer(&CatalogLock::try_acquire(&fx.config, "t")?)?
        .require_fresh(dest.id)?;
    fx.history().await?;
    let object = first_object(&fx, &dest, kind)?;
    let missing = open_store(&dest, &fx.namespace, None)?.object_name(&object);
    let name = fx.head_name(1)?;
    let key = testing::name(&fx.catalog()?, 1)?;
    let toggle = || -> Result<()> {
        *shared()
            .0
            .state()
            .objects
            .get_mut(&name)
            .and_then(|b| b.last_mut())
            .context("head")? ^= 1;
        Ok(())
    };
    toggle()?;
    decide(&fx, &fx.target, || Ok(format!("{key}\n"))).await?;
    toggle()?;
    shared()
        .0
        .state()
        .objects
        .remove(&missing)
        .context("object")?;
    let admin = fx.admin()?;
    let sibling = fx.head_name(2)?;
    let locked = name.clone();
    let mode = Arc::new(AtomicUsize::new(0));
    let gate = mode.clone();
    let bad = serve(&fx, move |r, _| {
        if r.key == locked && r.query.contains_key("retention") {
            return Some(dated(100).into());
        }
        if r.query.contains_key("versions") && r.query.get("prefix") == Some(&missing) {
            match gate.load(Ordering::Relaxed) {
                0 => return Some(page(&missing, &marker(&missing, "hidden", true))),
                1 => return Some(Reply::error(403, "AccessDenied").into()),
                _ => {}
            }
        }
        None
    });
    for step in 0..3 {
        // A settled sweep also removed the piece from the working catalog.
        if step == 2
            && let ObjectKey::CatalogPiece(piece) = &object
        {
            let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
            assert_eq!(
                db.execute(
                    "DELETE FROM CatalogObjects WHERE dest_id=? AND kind='piece' AND hash=?",
                    rusqlite::params![dest.id, piece.hash]
                )?,
                1
            );
        }
        mode.store(step, Ordering::Relaxed);
        let (result, summary) = fx.prune(Some(&admin), 0).await?;
        assert_eq!(
            result.is_ok(),
            step == 2,
            "{kind} step {step}: {result:?} {summary:?}"
        );
        assert!(shared().0.state().objects.contains_key(&name));
        assert_eq!(shared().0.state().objects.contains_key(&sibling), step != 2);
    }
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn adopted_witness_needs_another_run() -> Result<()> {
    let mut fx = Fixture::on_disk()?;
    fx.history().await?;
    let key = testing::name(&fx.catalog()?, 1)?;
    let recovered = retained::recover_from(&fx, 3, disk(&fx)?).await?;
    fx.config = recovered.path().to_owned();
    fx.run().await?;
    let err = give_up_head::local_pair(&fx.catalog()?, disk(&fx)?, key)
        .err()
        .context("accepted")?;
    assert!(
        err.to_string()
            .contains("Run the backup once more, then try again."),
        "{err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn hidden_manifest_is_not_gone() -> Result<()> {
    locked_missing("manifest").await
}

#[tokio::test]
async fn locked_head_with_missing_piece() -> Result<()> {
    locked_missing("piece").await
}

#[tokio::test]
async fn damaged_manifest_names_head_to_remove() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let dest = fx.catalog()?.destinations()?.pop().context("disk")?;
    let key = testing::name(&fx.catalog()?, 1)?;
    let path = head(&fx, 1)?;
    flip(&path)?;
    decide(&fx, &dest.target, || Ok(format!("{key}\n"))).await?;
    flip(&path)?;
    flip(
        &open_store(&dest, &fx.namespace, None)?
            .report_path(&first_object(&fx, &dest, "manifest")?),
    )?;
    let (result, summary) = fx.prune(None, 0).await?;
    let reason = summary
        .destinations
        .first()
        .context("disk")?
        .reasons
        .join(" ");
    assert!(
        result.is_err()
            && path.exists()
            && reason.contains("by hand")
            && reason.contains(&key.to_string()),
        "{reason}"
    );
    Ok(())
}

#[tokio::test]
async fn unpublished_completion_needs_a_run() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    flip(&head(&fx, 1)?)?;
    rusqlite::Connection::open(fx.catalog()?.db_path())?.execute(
        "INSERT INTO Versions(scanned_at,completed_at,system,created_gen,needs_gen) VALUES(unixepoch(),unixepoch(),?1,4,4)",[std::env::consts::OS])?;
    let err = decide(&fx, disk(&fx)?, || anyhow::bail!("unexpected consent"))
        .await
        .err()
        .context("accepted")?;
    let reason = format!("{err:#}");
    assert!(
        reason.contains("version 4")
            && reason.contains("Run the backup once more, then try again."),
        "{reason}"
    );
    Ok(())
}

async fn barrier(fx: &Fixture, id: i64, target: &str) -> Result<()> {
    let db = fx.catalog()?;
    assert!(!db.prune_barrier_met(id)?);
    let key = testing::name(&db, 1)?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let writable = SqliteCatalog::open(db.db_path())?;
    if target == fx.target {
        give_up_head::prepare(
            &writable,
            &lock,
            target,
            key,
            Some(&fx.config.join(format!("admin-{}.yml", fx.prefix))),
        )?;
    }
    let result = Box::pin(give_up_head::execute(
        &writable,
        lock,
        &fx.phrase,
        target,
        key,
        &mut Vec::new(),
        || {
            ensure!(db.prune_barrier_met(id)?, "asked before publication");
            Ok(format!("{key}\n"))
        },
    ))
    .await;
    result?;
    assert_eq!(db.given_up_heads()?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn repaired_pack_then_three_runs() -> Result<()> {
    let fx = Fixture::new()?;
    fx.run().await?;
    let shard = fs::read_dir(namespace_dir(&fx.disk)?.join("packs"))?
        .next()
        .context("shard")??;
    let pack = fs::read_dir(shard.path())?.next().context("pack")??;
    fs::write(pack.path(), b"damaged")?;
    let lock = CatalogLock::try_acquire(&fx.config, "t")?;
    Box::pin(crate::engine::verify::verify(&fx.config, "t", Some(lock))).await?;
    fx.history().await?;
    flip(&head(&fx, 1)?)?;
    let (_, summary) = fx.prune(None, 0).await?;
    let advice = summary
        .destinations
        .iter()
        .find(|s| s.id == 1)
        .context("disk")?
        .reasons
        .join(" ");
    barrier(&fx, 1, disk(&fx)?).await?;
    assert!(advice.contains("give-up-head"), "{advice}");
    Ok(())
}

#[tokio::test]
async fn dated_retirement_then_one_run() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let name = fx.head_name(1)?;
    let locked = name.clone();
    let bad = serve(&fx, move |r, _| {
        (r.key == locked && r.query.contains_key("retention")).then(|| dated(100).into())
    });
    let (code, doc) = command(&fx, 1, &["--keep-last", "2"]).await?;
    assert_eq!(code, 0, "{doc}");
    assert_ne!(retiring(&fx)?.len(), 0);
    fx.run().await?;
    *shared()
        .0
        .state()
        .objects
        .get_mut(&name)
        .and_then(|b| b.last_mut())
        .context("head")? ^= 1;
    barrier(&fx, remote(&fx)?.id, &fx.target).await?;
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn restored_after_sweep() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let path = head(&fx, 1)?;
    let key = testing::name(&fx.catalog()?, 1)?;
    flip(&path)?;
    decide(&fx, disk(&fx)?, || Ok(format!("{key}\n"))).await?;
    let now = std::time::SystemTime::now() + Duration::from_hours(48);
    for i in 0..3 {
        if i == 1 {
            assert!(!fx.catalog()?.prune_manifest_recorded(1, 1)?);
            flip(&path)?;
        }
        let (result, summary) = crate::engine::prune::live::CLOCK
            .scope(Arc::new(move || now), fx.prune(None, 0))
            .await?;
        result.with_context(|| format!("{summary:?}"))?;
    }
    assert!(!path.exists());
    Ok(())
}

#[tokio::test]
async fn blocked_sweep_warns_each_time() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    fs::write(head(&fx, 1)?, b"short")?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    for last in ["2", "1"] {
        let (code, doc) = invoke(&fx, 1, &["--keep-last", last], None).await?;
        assert_eq!(code, 0, "{doc}");
        let text = doc.pointer("/summary").context("summary")?.to_string();
        assert!(text.contains(&key) && text.contains("by hand"), "{text}");
        assert_eq!(fx.catalog()?.status()?.completed, last.parse::<u64>()?);
    }
    Ok(())
}

#[tokio::test]
async fn restored_after_sweep_waits_for_r2_unlock() -> Result<()> {
    use crate::storage::s3::mock::cloud;
    let _guard = r2::BUCKET.lock().await;
    r2::answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.history().await?;
    let name = fx.head_name(1)?;
    let key = testing::name(&fx.catalog()?, 1)?;
    let toggle = || -> Result<()> {
        *cloud()
            .state()
            .objects
            .get_mut(&name)
            .and_then(|b| b.last_mut())
            .context("head")? ^= 1;
        Ok(())
    };
    toggle()?;
    decide(&fx, &fx.target, || Ok(format!("{key}\n"))).await?;
    crate::engine::prune::live::CLOCK
        .scope(clock(2 * 86400), fx.prune(None, 0))
        .await?
        .0?;
    assert!(!fx.catalog()?.prune_manifest_recorded(remote(&fx)?.id, 1)?);
    toggle()?;
    r2::answers(|r, s| s.r2_rule(r, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert!(cloud().state().objects.contains_key(&name));
    r2::answers(|_, _| None);
    fx.prune(None, 0).await?.0?;
    assert!(!cloud().state().objects.contains_key(&name));
    Ok(())
}

#[tokio::test]
async fn stray_files_do_not_block_consent() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let path = head(&fx, 1)?;
    flip(&path)?;
    let key = testing::name(&fx.catalog()?, 1)?;
    for dir in path.ancestors().skip(1).take(2) {
        fs::write(dir.join(".stray"), b"junk")?;
    }
    let unknown = namespace_dir(&fx.disk)?.join("heads/unknown");
    fs::create_dir(&unknown)?;
    let error = decide(&fx, disk(&fx)?, || anyhow::bail!("unexpected prompt"))
        .await
        .err()
        .context("unknown directory passed")?;
    assert!(format!("{error:#}").contains("heads/unknown"), "{error:#}");
    fs::remove_dir(unknown)?;
    decide(&fx, disk(&fx)?, || Ok(format!("{key}\n"))).await
}

#[tokio::test]
async fn further_decay_is_invalid() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let path = head(&fx, 1)?;
    flip(&path)?;
    let key = testing::name(&fx.catalog()?, 1)?;
    decide(&fx, disk(&fx)?, || Ok(format!("{key}\n"))).await?;
    let mut bytes = fs::read(&path)?;
    *bytes.get_mut(200).context("certificate")? ^= 1;
    for damage in [bytes, b"short".to_vec()] {
        fs::write(&path, &damage)?;
        let (result, summary) = fx.prune(None, 0).await?;
        result.with_context(|| format!("{summary:?}"))?;
        assert_eq!(
            summary.destinations.first().context("disk")?.foreign_heads,
            1
        );
        assert_eq!(fs::read(&path)?, damage);
    }
    Ok(())
}

#[tokio::test]
async fn stale_siblings_can_be_decided_in_turn() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    fx.run().await?;
    for mask in [1, 2] {
        for n in 1..=2 {
            let path = head(&fx, n)?;
            let mut bytes = fs::read(&path)?;
            *bytes.last_mut().context("signature")? ^= mask;
            fs::write(path, bytes)?;
        }
        for n in 1..=2 {
            let key = testing::name(&fx.catalog()?, n)?;
            let mut output = Vec::new();
            choose(&fx, disk(&fx)?, n, &mut output, || Ok(format!("{key}\n"))).await?;
            if n == 1 {
                assert!(String::from_utf8(output)?.contains("Also needs a decision"));
                assert!(fx.prune(None, 0).await.and_then(|(r, _)| r).is_err());
            }
        }
    }
    fx.prune(None, 0).await?.0
}

#[tokio::test]
async fn one_more_run_advice() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.run().await?;
    fx.run().await?;
    flip(&head(&fx, 1)?)?;
    let err = decide(&fx, disk(&fx)?, || anyhow::bail!("unexpected consent"))
        .await
        .err()
        .context("accepted")?;
    assert!(
        err.to_string()
            .contains("Run the backup once more, then try again."),
        "{err:#}"
    );
    Ok(())
}
