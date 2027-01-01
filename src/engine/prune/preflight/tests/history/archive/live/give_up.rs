use super::*;
use crate::engine::prune::{give_up_head, testing};
mod evidence;
mod retries;

async fn decide(fx: &Fixture, target: &str, answer: impl FnOnce() -> Result<String>) -> Result<()> {
    choose(fx, target, 1, &mut Vec::new(), answer).await
}

async fn choose(
    fx: &Fixture,
    target: &str,
    generation: u64,
    out: &mut Vec<u8>,
    answer: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let key = testing::name(&db, generation)?;
    Box::pin(give_up_head::execute(
        &db, lock, &fx.phrase, target, key, out, answer,
    ))
    .await
}

fn flip(path: &std::path::Path) -> Result<()> {
    let mut bytes = fs::read(path)?;
    *bytes.last_mut().context("head")? ^= 1;
    fs::write(path, bytes)?;
    Ok(())
}

async fn publish(fx: &Fixture) -> Result<()> {
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    crate::engine::format1::publish(&db, lock, true)
        .await?
        .ensure_not_refused()
}

#[tokio::test]
async fn give_up_reports_damage_but_recovery_does_not_inherit_consent() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    publish(&fx).await?;
    let target = fx.disk.to_str().context("disk")?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let path = crate::engine::testing::namespace_dir(&fx.disk)?.join(&key);
    flip(&path)?;
    decide(&fx, target, || Ok(format!("{key}\n"))).await?;
    let report = crate::engine::status::status(&fx.config, "t", i64::try_from(NOW)?, None, None)?;
    let checked = crate::engine::verify::verify(&fx.config, "t", None).await?;
    // Told every time, and no alarm for ever: that would hide a new one.
    assert!(
        report
            .given_up_heads
            .iter()
            .any(|s| s.contains(&key) && s.contains("recorded then, not checked here"))
            && !report.reasons.iter().any(|s| s.contains(&key))
            && checked.given_up_heads.iter().any(|s| s.contains(&key))
            && checked.troubles.is_empty(),
        "{:?} {:?}",
        report.reasons,
        checked.troubles
    );
    flip(&path)?;
    let restored = crate::engine::verify::verify(&fx.config, "t", None).await?;
    assert!(
        restored.troubles.is_empty()
            && restored
                .given_up_heads
                .iter()
                .any(|s| s.contains("authenticates")),
        "{:?}",
        restored.troubles
    );
    let original = fs::read(&path)?;
    let mut other = original.clone();
    *other.last_mut().context("signature")? ^= 2;
    fs::write(&path, other)?;
    let changed = crate::engine::verify::verify(&fx.config, "t", None).await?;
    assert!(
        changed
            .troubles
            .as_slice()
            .iter()
            .any(|s| s.contains(&key) && s.contains("changed"))
    );
    fs::write(&path, original)?;
    flip(&path)?;
    publish(&fx).await?;
    let generation = fx
        .catalog()?
        .prune_witnesses(1)?
        .first()
        .context("published")?
        .0;
    let config = retained::recover_from(&fx, generation, target).await?;
    let db = rusqlite::Connection::open(config.path().join("t.db"))?;
    assert_eq!(
        db.query_one("SELECT count(*) FROM GivenUpHeads", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn give_up_never_resumes_an_old_receipt_or_ignores_replacement_bytes() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    publish(&fx).await?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let dest = db.destinations()?.pop().context("disk")?;
    let marker = dest.ident.context("marker")?;
    let key = testing::name(&db, 1)?;
    let path = crate::engine::testing::namespace_dir(&fx.disk)?.join(key.to_string());
    let original = fs::read(&path)?;
    db.record_head_deletes(
        dest.id,
        marker,
        &[(ObjectKey::Format1Head(key.into()), original.clone())],
        3,
    )?;
    flip(&path)?;
    decide(&fx, &dest.target, || Ok(format!("{key}\n"))).await?;
    fs::write(&path, &original)?;
    let mut other = original.clone();
    *other.last_mut().context("signature")? ^= 2;
    fs::write(&path, &other)?;
    assert!(
        fx.prune(None, 0)
            .await
            .and_then(|(result, _)| result)
            .is_err()
    );
    assert_eq!(fs::read(&path)?, other);
    fs::write(&path, &original)?;
    flip(&path)?;
    let damaged = fs::read(&path)?;
    fx.prune(None, 0).await?.0?;
    assert_eq!(fs::read(&path)?, damaged);
    assert_eq!(db.pending_head_deletes(marker)?, 0);
    fs::write(&path, original)?;
    let (result, summary) = fx.prune(None, 1).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert!(!path.try_exists()?);
    Ok(())
}

#[tokio::test]
async fn give_up_needs_bytes_and_never_sends_a_delete_to_a_plain_bucket() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    publish(&fx).await?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let name = fx.head_name(1)?;
    let mut bytes = objects(&shared().0, &name).remove(&name).context("head")?;
    *bytes.last_mut().context("signature")? ^= 1;
    shared().0.state().objects.insert(name.clone(), bytes);
    let denied = Arc::new(AtomicUsize::new(1));
    let gate = denied.clone();
    let prefix = fx.prefix.clone();
    let deletes = Arc::new(AtomicUsize::new(0));
    let sent = deletes.clone();
    shared().0.add_hook(move |r, _| {
        if r.method == "DELETE" && r.key.starts_with(&prefix) {
            sent.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(403, "AccessDenied").into());
        }
        (r.key == name && r.method == "GET" && gate.load(Ordering::Relaxed) > 0)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let mut asked = false;
    let refused = decide(&fx, &fx.target, || {
        asked = true;
        Ok(format!("{key}\n"))
    })
    .await;
    assert!(!asked && refused.is_err());
    let (_, summary) = fx.prune(None, 0).await?;
    let refusal = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("plain bucket")?
        .reasons
        .join(" ");
    assert!(
        refusal.contains("Cannot read") && !refusal.contains("give-up-head"),
        "{refusal}"
    );
    denied.store(0, Ordering::Relaxed);
    let (_, summary) = fx.prune(None, 0).await?;
    let advice = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("plain bucket")?
        .reasons
        .join(" ");
    assert!(
        advice.contains("give-up-head") && !advice.contains("--s3-admin-config"),
        "{advice}"
    );
    decide(&fx, &fx.target, || Ok(format!("{key}\n"))).await?;
    assert_eq!(deletes.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn give_up_checks_local_acknowledgments_before_unlock() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.run().await?;
    let target = fx.disk.to_str().context("disk")?;
    let check = |target, generation| {
        let lock = CatalogLock::try_acquire(&fx.config, "t")?;
        let db = fx.catalog()?;
        give_up_head::prepare(&db, &lock, target, testing::name(&db, generation)?, None)
    };
    let advice = |n| -> Result<()> {
        let err = check(target, n).err().context("accepted")?;
        ensure!(
            err.to_string()
                .contains("Run the backup once more, then try again."),
            "{err:#}"
        );
        Ok(())
    };
    advice(1)?;
    fx.run().await?;
    fx.run().await?;
    assert!(check("unknown", 1).is_err());
    advice(2)?;
    advice(3)?;
    check(target, 1)
}

#[tokio::test]
async fn give_up_admin_reads_and_publishes_with_the_selected_key() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let name = fx.head_name(1)?;
    let mut bytes = objects(&shared().0, &name).remove(&name).context("head")?;
    *bytes.last_mut().context("signature")? ^= 1;
    shared().0.state().objects.insert(name, bytes);
    let bad = serve(&fx, |_, _| None);
    let (_, summary) = fx.prune(Some(&admin), 0).await?;
    let advice = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("admin bucket")?
        .reasons
        .join(" ");
    assert!(
        advice.contains("give-up-head") && advice.contains("--s3-admin-config FILE"),
        "{advice}"
    );
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let key = testing::name(&db, 1)?;
    give_up_head::prepare(&db, &lock, &fx.target, key, Some(&admin))?;
    Box::pin(give_up_head::execute(
        &db,
        lock,
        &fx.phrase,
        &fx.target,
        key,
        &mut Vec::new(),
        || Ok(format!("{key}\n")),
    ))
    .await?;
    assert_eq!(
        db.given_up_heads()?
            .pop()
            .context("decision")?
            .version
            .as_deref(),
        Some(ID)
    );
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn give_up_warns_when_only_the_current_read_fails() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let name = fx.head_name(1)?;
    let bad = serve(&fx, move |r, _| {
        (r.method == "GET" && r.key == name && !r.query.contains_key("versionId"))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let key = testing::name(&db, 1)?;
    give_up_head::prepare(&db, &lock, &fx.target, key, Some(&admin))?;
    let mut out = Vec::new();
    let declined = Box::pin(give_up_head::execute(
        &db,
        lock,
        &fx.phrase,
        &fx.target,
        key,
        &mut out,
        || Ok("no\n".into()),
    ))
    .await;
    assert!(
        String::from_utf8(out)?.contains("its stored version is intact; check access first"),
        "{declined:?}"
    );
    assert!(declined.is_err() && db.given_up_heads()?.is_empty());
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn give_up_certified_damage_releases_packs_not_the_version() -> Result<()> {
    let fx = Fixture::with_hosts(&["giveup"])?;
    fx.history().await?;
    publish(&fx).await?;
    let name = fx.head_name(1)?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let mut damaged = objects(&shared().0, &name).remove(&name).context("head")?;
    *damaged.last_mut().context("signature")? ^= 1;
    shared()
        .0
        .state()
        .objects
        .insert(name.clone(), damaged.clone());
    let changed = Arc::new(AtomicUsize::new(0));
    let state = changed.clone();
    let target = name.clone();
    let bad = serve_signed("GIVEUP".into(), move |r, s| {
        if state.load(Ordering::Relaxed) == 5 && r.method == "HEAD" && r.key == target {
            return Some(s.answer(r).header("x-amz-version-id", "different").into());
        }
        if (matches!(state.load(Ordering::Relaxed), 3 | 5) && r.query.contains_key("versions"))
            || (state.load(Ordering::Relaxed) == 4 && r.query.contains_key("versionId"))
        {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        if state.load(Ordering::Relaxed) == 1 && r.query.contains_key("versions") {
            let prefix = r.query.get("prefix")?;
            return Some(page(
                prefix,
                &current(s, prefix).replace("original", "different"),
            ));
        }
        if state.load(Ordering::Relaxed) == 2
            && r.key == target
            && r.method == "GET"
            && !r.query.contains_key("versionId")
        {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    let before = objects(&shared().0, &fx.prefix);
    let refused = decide(&fx, &fx.target, || {
        changed.store(1, Ordering::Relaxed);
        Ok(format!("{key}\n"))
    })
    .await;
    assert!(refused.is_err() && fx.catalog()?.given_up_heads()?.is_empty());
    changed.store(0, Ordering::Relaxed);
    decide(&fx, &fx.target, || Ok(format!("{key}\n"))).await?;
    assert_eq!(before, objects(&shared().0, &fx.prefix));
    for denial in [3, 4] {
        changed.store(denial, Ordering::Relaxed);
        let report = crate::engine::verify::verify(&fx.config, "t", None).await?;
        assert!(
            report.troubles.is_empty()
                && report
                    .given_up_heads
                    .iter()
                    .any(|s| s.contains("no permission")),
            "{:?}",
            report.troubles
        );
    }
    changed.store(5, Ordering::Relaxed);
    let changed_id = crate::engine::verify::verify(&fx.config, "t", None).await?;
    let troubles = changed_id.troubles.as_slice().join(" ");
    assert!(
        troubles.contains("version changed"),
        "{:?}",
        changed_id.given_up_heads
    );
    changed.store(1, Ordering::Relaxed);
    let report = crate::engine::verify::verify(&fx.config, "t", None).await?;
    assert!(!report.troubles.is_empty());
    changed.store(2, Ordering::Relaxed);
    let (result, summary) = fx.prune(None, 2).await?;
    assert!(result.is_ok(), "{result:?} {summary:?}");
    assert_eq!(fx.catalog()?.status()?.completed, 2);
    // Repacking can create a replacement while removing the original.
    let after = objects(&shared().0, &fx.prefix);
    let gone = before
        .keys()
        .filter(|n| n.contains("/packs/") && !after.contains_key(*n))
        .count();
    assert_eq!(gone, 1, "{summary:?}");
    assert_eq!(
        summary
            .destinations
            .iter()
            .find(|at| at.label == fx.target)
            .context("bucket")?
            .packs,
        1
    );
    assert_eq!(objects(&shared().0, &name).remove(&name), Some(damaged));
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn give_up_records_only_the_exact_damaged_head() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    publish(&fx).await?;
    let target = fx.disk.to_str().context("disk")?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let path = crate::engine::testing::namespace_dir(&fx.disk)?.join(&key);
    flip(&path)?;
    let bytes = fs::read(&path)?;
    let before = fx.catalog()?.prune_witnesses(1)?;
    decide(&fx, target, || Ok(format!("{key}\n"))).await?;
    assert_eq!(fs::read(&path)?, bytes);
    assert_eq!(fx.catalog()?.prune_witnesses(1)?, before);
    let recorded: [u8; 32] = rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one(
        "SELECT digest FROM GivenUpHeads WHERE name=?",
        [key],
        |row| row.get(0),
    )?;
    assert_eq!(recorded, *blake3::hash(&bytes).as_bytes());
    Ok(())
}

#[tokio::test]
async fn give_up_refusal_does_not_store_unproved_names() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let db = fx.catalog()?;
    let root = crate::engine::testing::namespace_dir(&fx.disk)?;
    let higher = root.join(testing::name(&db, 12)?.to_string());
    fs::copy(root.join(testing::name(&db, 3)?.to_string()), &higher)?;
    fs::write(root.join(testing::name(&db, 1 << 62)?.to_string()), b"junk")?;
    flip(&root.join(testing::name(&db, 1)?.to_string()))?;
    let result = decide(&fx, fx.disk.to_str().context("target")?, || {
        anyhow::bail!("unexpected prompt")
    })
    .await;
    assert!(result.is_err());
    let seen = rusqlite::Connection::open(db.db_path())?.query_one(
        "SELECT seen_gen FROM Format1State",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    assert_eq!(seen, 3);
    assert!(!root.join(testing::name(&db, 4)?.to_string()).try_exists()?);
    Ok(())
}

#[tokio::test]
async fn give_up_publishes_only_here_after_three_runs() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let other = objects(&shared().0, &fx.prefix);
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let root = crate::engine::testing::namespace_dir(&fx.disk)?;
    flip(&root.join(&key))?;
    let target = fx.disk.to_str().context("target")?;
    decide(&fx, target, || Ok(format!("{key}\n"))).await?;
    assert_eq!(other, objects(&shared().0, &fx.prefix));
    assert_eq!(
        fx.catalog()?
            .prune_witnesses(1)?
            .iter()
            .map(|w| w.0)
            .collect::<Vec<_>>(),
        [4, 3]
    );
    fx.prune(None, 2).await?.0?;
    Ok(())
}

#[tokio::test]
async fn give_up_r2_keeps_the_publication_on_no_without_version_reads() -> Result<()> {
    use crate::storage::s3::mock::cloud;
    let _guard = r2::BUCKET.lock().await;
    r2::answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.history().await?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let name = fx.head_name(1)?;
    {
        let mut state = cloud().state();
        state.log.clear();
        *state
            .objects
            .get_mut(&name)
            .and_then(|bytes| bytes.last_mut())
            .context("signature")? ^= 1;
    }
    let mut out = Vec::new();
    let declined = choose(&fx, &fx.target, 1, &mut out, || Ok("no\n".into())).await;
    assert!(declined.is_err() && fx.catalog()?.given_up_heads()?.is_empty());
    assert!(
        cloud().state().objects.contains_key(&fx.head_name(4)?),
        "{declined:?}"
    );
    assert!(String::from_utf8(out)?.starts_with("Publishing one more catalog first."));
    decide(&fx, &fx.target, || Ok(format!("{key}\n"))).await?;
    assert!(!cloud().state().objects.contains_key(&fx.head_name(5)?));
    let second = testing::name(&fx.catalog()?, 2)?.to_string();
    let name = fx.head_name(2)?;
    *cloud()
        .state()
        .objects
        .get_mut(&name)
        .and_then(|b| b.last_mut())
        .context("second head")? ^= 1;
    choose(&fx, &fx.target, 2, &mut Vec::new(), || {
        Ok(format!("{second}\n"))
    })
    .await?;
    assert!(
        !cloud()
            .state()
            .log
            .iter()
            .any(|r| r.starts_with("DELETE ") || r.contains("versions"))
    );
    fx.prune(None, 2).await?.0?;
    fx.recover_kept(&fx.target, "after-decision").await
}

#[tokio::test]
async fn give_up_multiple_old_heads_restore_kept_versions() -> Result<()> {
    for (later, invalid) in [(false, false), (true, false), (false, true)] {
        let fx = Fixture::on_disk()?;
        fx.history().await?;
        fs::write(&fx.file, b"fourth")?;
        fx.run().await?;
        publish(&fx).await?;
        let target = fx.disk.to_str().context("disk")?;
        let root = crate::engine::testing::namespace_dir(&fx.disk)?;
        let first = testing::name(&fx.catalog()?, 1)?.to_string();
        let second = testing::name(&fx.catalog()?, 2)?.to_string();
        flip(&root.join(&first))?;
        let path = root.join(&second);
        if invalid {
            let mut bytes = fs::read(&path)?;
            *bytes.get_mut(200).context("certificate")? ^= 1;
            fs::write(&path, bytes)?;
        } else if !later {
            flip(&path)?;
        }
        let mut out = Vec::new();
        choose(&fx, target, 1, &mut out, || Ok(format!("{first}\n"))).await?;
        assert_eq!(
            String::from_utf8(out)?.contains(&format!("Also needs a decision: {second}")),
            !later && !invalid
        );
        if later {
            flip(&path)?;
        }
        if !invalid {
            choose(&fx, target, 2, &mut Vec::new(), || {
                Ok(format!("{second}\n"))
            })
            .await?;
        }
        let (result, summary) = fx.prune(None, 2).await?;
        result.with_context(|| format!("later={later} invalid={invalid}: {summary:?}"))?;
        assert_eq!(fx.catalog()?.status()?.completed, 2);
        retained::restore_version(&fx, &fx.config, 3, b"third").await?;
        retained::restore_version(&fx, &fx.config, 4, b"fourth").await?;
    }
    Ok(())
}

#[tokio::test]
async fn give_up_checks_the_answer_and_repeats_the_inventory() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    publish(&fx).await?;
    let target = fx.disk.to_str().context("disk")?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let path = crate::engine::testing::namespace_dir(&fx.disk)?.join(&key);
    flip(&path)?;
    let mut asked = false;
    let declined = decide(&fx, target, || {
        asked = true;
        Ok("1\n".into())
    })
    .await;
    assert!(asked && declined.is_err(), "{declined:?}");
    let root = crate::engine::testing::namespace_dir(&fx.disk)?;
    let extra = root.join("packs/aa").join("aa".repeat(32));
    let changed = decide(&fx, target, || {
        fs::create_dir_all(extra.parent().context("shard")?)?;
        fs::write(&extra, b"extra")?;
        Ok(format!("{key}\n"))
    })
    .await;
    assert!(
        changed.is_err(),
        "pack inventory changed during confirmation"
    );
    fs::remove_file(extra)?;
    let changed = decide(&fx, target, || {
        flip(&path)?;
        Ok(format!("{key}\n"))
    })
    .await;
    assert!(changed.is_err());
    let (result, _) = fx.prune(None, 2).await?;
    assert!(result.is_ok(), "{result:?}");
    Ok(())
}

#[tokio::test]
async fn give_up_goes_on_once_the_object_is_removed_by_hand() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    publish(&fx).await?;
    let target = fx.disk.to_str().context("disk")?;
    let key = testing::name(&fx.catalog()?, 1)?.to_string();
    let path = crate::engine::testing::namespace_dir(&fx.disk)?.join(&key);
    flip(&path)?;
    decide(&fx, target, || Ok(format!("{key}\n"))).await?;
    let damaged = fs::read(&path)?;
    fs::remove_file(&path)?;
    fx.prune(None, 0).await?.0?;
    let checked = crate::engine::verify::verify(&fx.config, "t", None).await?;
    assert!(
        checked.troubles.is_empty()
            && checked
                .given_up_heads
                .iter()
                .any(|s| s.contains("no longer there")),
        "{:?} {:?}",
        checked.troubles,
        checked.given_up_heads
    );
    // The decision stays with the bytes: back again, it still applies.
    fs::write(&path, damaged)?;
    fx.prune(None, 1).await?.0?;
    Ok(())
}
