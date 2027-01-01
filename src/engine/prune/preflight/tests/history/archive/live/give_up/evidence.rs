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
    assert!(
        verify(None)
            .await?
            .troubles
            .as_slice()
            .join(" ")
            .contains("bytes changed")
    );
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
