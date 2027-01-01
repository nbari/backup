use super::*;
use crate::engine::prune::fault::{HOOK, Point};
use crate::engine::testing::namespace_dir;

async fn restored(receipt: bool) -> Result<(Fixture, PathBuf, [u8; 16])> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let dest = db.destinations()?.pop().context("disk")?;
    let marker = dest.ident.context("marker")?;
    let key = testing::name(&db, 1)?;
    let path = namespace_dir(&fx.disk)?.join(key.to_string());
    flip(&path)?;
    decide(&fx, &dest.target, || Ok(format!("{key}\n"))).await?;
    // Remove head 2 first: its unlink would also sync the same directory.
    fx.prune(None, 0).await?.0?;
    flip(&path)?;
    if receipt {
        db.record_head_deletes(
            dest.id,
            marker,
            &[(ObjectKey::Format1Head(key.into()), fs::read(&path)?)],
            3,
        )?;
    }
    Ok((fx, path, marker))
}

async fn final_fence(resume: bool) -> Result<()> {
    let (fx, path, marker) = restored(resume).await?;
    let replaced = path.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |point| {
                if point == Point::BeforeHeadDispatchFence {
                    flip(&replaced)?;
                }
                Ok(())
            }),
            fx.prune(None, 0),
        )
        .await?;
    assert!(
        path.exists(),
        "excluded head unlinked: {result:?} {summary:?}"
    );
    assert!(result.is_err() && fx.catalog()?.pending_head_deletes(marker)? > 0);
    Ok(())
}

#[tokio::test]
async fn changed_exclusion_stops_sibling_delete() -> Result<()> {
    for invalid_first in [false, true] {
        let fx = Fixture::on_disk()?;
        fx.history().await?;
        let key = testing::name(&fx.catalog()?, 1)?;
        let root = namespace_dir(&fx.disk)?;
        let path = root.join(key.to_string());
        flip(&path)?;
        decide(&fx, fx.disk.to_str().context("disk")?, || {
            Ok(format!("{key}\n"))
        })
        .await?;
        let sibling = root.join(testing::name(&fx.catalog()?, 2)?.to_string());
        let mut replacement = b"short".to_vec();
        if invalid_first {
            replacement = fs::read(&path)?;
            fs::write(&path, b"short")?;
        }
        let (result, summary) = HOOK
            .scope(
                Box::new(move |point| {
                    if point == Point::BeforeHeadDispatchFence {
                        fs::write(&path, &replacement)?;
                    }
                    Ok(())
                }),
                fx.prune(None, 0),
            )
            .await?;
        assert!(
            result.is_err() && sibling.exists(),
            "invalid first={invalid_first}: {result:?} {summary:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn new_receipt_rechecks_exclusion() -> Result<()> {
    final_fence(false).await
}

#[tokio::test]
async fn resumed_receipt_rechecks_exclusion() -> Result<()> {
    final_fence(true).await
}

#[tokio::test]
async fn absent_receipt_syncs_parent() -> Result<()> {
    use crate::storage::local::directory_syncs;
    let (fx, path, marker) = restored(true).await?;
    let parent = path.parent().context("parent")?;
    fs::remove_file(&path)?;
    let before = directory_syncs(parent);
    fx.prune(None, 0).await?.0?;
    assert_eq!(fx.catalog()?.pending_head_deletes(marker)?, 0);
    assert!(directory_syncs(parent) > before, "absence not synced");
    Ok(())
}

#[tokio::test]
async fn public_check_cannot_clear_a_damaged_tag() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let db = fx.catalog()?;
    let key = testing::name(&db, 1)?;
    let path = namespace_dir(&fx.disk)?.join(key.to_string());
    let damage = || -> Result<()> {
        let mut bytes = fs::read(&path)?;
        let offset = bytes.len() - crate::format1::sign::SIGNATURE_LEN - 32;
        *bytes.get_mut(offset).context("tag")? ^= 1;
        fs::write(&path, bytes)?;
        Ok(())
    };
    damage()?;
    decide(&fx, fx.disk.to_str().context("disk")?, || {
        Ok(format!("{key}\n"))
    })
    .await?;
    let verify = |lock| Box::pin(crate::engine::verify::verify(&fx.config, "t", lock));
    let repaired = verify(Some(CatalogLock::try_acquire(&fx.config, "t")?)).await?;
    assert!(
        !repaired
            .given_up_heads
            .join(" ")
            .contains("authenticates again"),
        "{:?}",
        repaired.given_up_heads
    );
    fs::rename(db.format1_key_path(), fx.config.join("saved"))?;
    let checked = verify(None).await?;
    assert!(
        checked.troubles.is_empty() && checked.given_up_heads.join(" ").contains("not checked"),
        "{:?}",
        checked.given_up_heads
    );
    damage()?;
    let issue = verify(None).await?.troubles.as_slice().join(" ");
    assert!(
        issue.contains("bytes changed")
            && issue.contains("not checked")
            && !issue.contains("cleanup blocked"),
        "{issue}"
    );
    Ok(())
}

#[tokio::test]
async fn uncommitted_writer_cannot_clear_damage() -> Result<()> {
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let db = fx.catalog()?;
    let key = testing::name(&db, 1)?;
    let target = fx.disk.to_str().context("disk")?;
    let other = retained::recover_from(&fx, 3, target).await?;
    let path = namespace_dir(&fx.disk)?.join(key.to_string());
    let mut bytes = fs::read(&path)?;
    let offset = bytes.len() - crate::format1::sign::SIGNATURE_LEN - 32;
    *bytes.get_mut(offset).context("tag")? ^= 1;
    fs::write(path, bytes)?;
    decide(&fx, target, || Ok(format!("{key}\n"))).await?;
    fs::copy(other.path().join("t.writer"), db.format1_key_path())?;
    let report = crate::engine::verify::verify(&fx.config, "t", None).await?;
    let note = report.given_up_heads.join(" ");
    assert!(
        note.contains("not checked") && !note.contains("authenticates again"),
        "{note}"
    );
    Ok(())
}

#[tokio::test]
async fn versioned_stray_blocks_writer_despite_bad_history() -> Result<()> {
    let mut fx = Fixture::new()?;
    fx.history().await?;
    let recovered = retained::recover_from(&fx, 3, &fx.target).await?;
    let original = std::mem::replace(&mut fx.config, recovered.path().to_owned());
    fx.run().await?;
    let later = fx.head_name(4)?;
    fx.config = original;
    let name = fx.head_name(1)?;
    let stray = format!("{}/.old", name.rsplit_once('/').context("parent")?.0);
    {
        let mut state = shared().0.state();
        let bytes = state.objects.remove(&later).context("later head")?;
        state.objects.insert(stray, bytes);
    }
    let admin = fx.admin()?;
    let bad = serve(&fx, |_, _| None);
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let key = testing::name(&db, 1)?;
    give_up_head::prepare(&db, &lock, &fx.target, key, Some(&admin))?;
    let err = Box::pin(give_up_head::execute(
        &db,
        lock,
        &fx.phrase,
        &fx.target,
        key,
        &mut Vec::new(),
        || anyhow::bail!("unexpected consent"),
    ))
    .await
    .err()
    .context("accepted")?;
    let state = rusqlite::Connection::open(db.db_path())?.query_one(
        "SELECT seen_gen,outranked,term_seen FROM Format1State CROSS JOIN Destinations WHERE dest_id=?",
        [remote(&fx)?.id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?,r.get::<_,i64>(2)?)),
    )?;
    assert_eq!(state, (3, true, 2), "{err:#}");
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn wrong_directory_gets_no_advice() -> Result<()> {
    use crate::format1::{object_name::HeadName, tree::TermSalt};
    let fx = Fixture::new()?;
    fx.history().await?;
    let key = testing::name(&fx.catalog()?, 1)?;
    let other = HeadName::new(
        key.directory.term,
        &TermSalt::parse(&[99; 32])?,
        key.generation,
    );
    let root = namespace_dir(&fx.disk)?;
    let path = root.join(other.to_string());
    fs::create_dir(path.parent().context("directory")?)?;
    fs::rename(root.join(key.to_string()), path)?;
    let (_, summary) = fx.prune(None, 0).await?;
    let advice = summary
        .destinations
        .iter()
        .find(|s| s.id == 1)
        .context("disk")?
        .reasons
        .join(" ");
    assert!(
        advice.contains(&other.to_string()) && !advice.contains("give-up-head"),
        "{advice}"
    );
    Ok(())
}
