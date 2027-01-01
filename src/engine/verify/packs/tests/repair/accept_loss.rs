use super::*;
use crate::engine::accept_loss;

mod exclusions;
mod obstacles;
mod rescue;
mod review;

#[tokio::test]
async fn accepted_unmapped_chunk_does_not_block_a_new_answer() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fs::write(fx.source.join("b"), b"second")?;
    let old = seed_local_pack(&fx, &[CONTENT], 0).await?;
    fx.run().await?;
    fs::remove_file(fx.pack_path(0, old)?)?;
    fs::remove_file(fx.source.join("a"))?;
    fx.accept(|n| Ok(n == 1)).await?;
    let conn = fx.raw()?;
    conn.execute_batch("DELETE FROM PackEntries WHERE enc_id IN (SELECT enc_id FROM Encodings JOIN LostChunks USING(chunk_id));
        DELETE FROM Packs WHERE NOT EXISTS(SELECT 1 FROM PackEntries pe WHERE pe.pack_id=Packs.pack_id);
        DELETE FROM Encodings WHERE chunk_id IN (SELECT chunk_id FROM LostChunks);")?;
    fs::remove_file(fx.source.join("b"))?;
    for hash in fx.copies(*fx.ids()?.first().context("disk")?)? {
        fs::remove_file(fx.pack_path(0, hash)?)?;
    }
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(report.contains("already accepted") && report.contains("no pack map"));
    assert_eq!(fx.accepted()?, 2);
    fs::write(fx.source.join("a"), CONTENT)?;
    fx.accept(no_question).await?;
    assert_eq!(fx.accepted()?, 1);
    fx.assert_restore(1, CONTENT).await?;
    Ok(())
}

impl Backup {
    async fn accept(&self, answer: impl FnOnce(u64) -> Result<bool>) -> Result<String> {
        self.excluding(&[], answer).await
    }

    async fn excluding(
        &self,
        excluded: &[String],
        answer: impl FnOnce(u64) -> Result<bool>,
    ) -> Result<String> {
        let mut output = Vec::new();
        accept_loss::execute(
            &self.catalog()?,
            Arc::new(CatalogLock::try_acquire(self.root(), "t")?),
            &self.words,
            excluded,
            &mut output,
            answer,
        )
        .await?;
        Ok(String::from_utf8(output)?)
    }

    fn accepted(&self) -> Result<i64> {
        Ok(self
            .raw()?
            .query_one("SELECT count(*) FROM LostChunks", [], |r| r.get(0))?)
    }
}

fn no_question(_: u64) -> Result<bool> {
    anyhow::bail!("unexpected question")
}

async fn gone() -> Result<Backup> {
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    fs::remove_file(fx.source.join("a"))?;
    Ok(fx)
}

#[tokio::test]
async fn source_returns_while_waiting_for_consent() -> Result<()> {
    let fx = gone().await?;
    let result = fx
        .accept(|_| {
            fs::write(fx.source.join("a"), CONTENT)?;
            Ok(true)
        })
        .await;
    assert!(result.is_err());
    assert_eq!(fx.accepted()?, 0);
    assert_eq!(fx.catalog()?.owed_publication(&fx.ids()?)?, [] as [i64; 0]);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn sole_pack_gone_accepts_once_and_publishes() -> Result<()> {
    let fx = gone().await?;
    let output = fx.accept(|n| Ok(n == 1)).await?;
    assert!(output.contains(&escaped_path(&fx.source.join("a"))));
    assert_eq!(fx.accepted()?, 1);
    assert_eq!(fx.seals(1)?, [(false, false)]);
    assert_eq!(fx.catalog()?.owed_publication(&fx.ids()?)?, [] as [i64; 0]);
    fx.accept(no_question).await?;
    assert_eq!(fx.accepted()?, 1);
    fs::write(fx.source.join("a"), CONTENT)?;
    fx.accept(no_question).await?;
    assert_eq!(fx.accepted()?, 0);
    fx.assert_restore(1, CONTENT).await?;
    Ok(())
}

#[tokio::test]
async fn away_disk_stops_before_changing_first_disk_credit() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    fs::rename(
        fx.dests.last().context("second disk")?,
        fx.root().join("away"),
    )?;
    let err = fx
        .accept(|_| Ok(true))
        .await
        .err()
        .context("accepted while away")?;
    assert!(format!("{err:#}").contains("dest1"));
    assert!(format!("{err:#}").contains("backup edit t --rm-to"));
    assert_eq!(fx.seals(1)?, [(true, true); 2]);
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn declined_and_swapped_names_do_not_commit() -> Result<()> {
    let fx = gone().await?;
    let mut asked = false;
    assert!(
        fx.accept(|_| {
            asked = true;
            Ok(false)
        })
        .await
        .is_err()
    );
    assert!(asked);
    assert_eq!(fx.accepted()?, 0);
    let result = fx
        .accept(|n| {
            assert_eq!(n, 1);
            assert_eq!(
                fx.raw()?
                    .execute("UPDATE Entries SET name=x'62' WHERE name=x'61'", [])?,
                1
            );
            Ok(true)
        })
        .await;
    assert!(format!("{:#}", result.err().context("accepted swapped names")?).contains("changed"));
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn run_publishes_after_acceptance_stopped_before_publication() -> Result<()> {
    let fx = gone().await?;
    fx.raw()?.execute_batch(
        "CREATE TRIGGER stop BEFORE INSERT ON Format1Publications
            WHEN EXISTS (SELECT 1 FROM LostChunks)
            BEGIN SELECT RAISE(ABORT,'stop before publish'); END;",
    )?;
    let result = fx.accept(|_| Ok(true)).await;
    assert!(
        format!("{:#}", result.err().context("publication did not stop")?).contains("publication")
    );
    assert_eq!(fx.accepted()?, 1);
    assert_eq!(fx.catalog()?.owed_publication(&fx.ids()?)?, fx.ids()?);
    fx.raw()?.execute_batch("DROP TRIGGER stop")?;
    fx.run().await?;
    assert_eq!(fx.catalog()?.owed_publication(&fx.ids()?)?, [] as [i64; 0]);
    let image = Connection::open(fx.root().join("t.images/content.db"))?;
    assert_eq!(
        image.query_one("SELECT count(*) FROM LostChunks", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn shared_bytes_and_hard_links_count_each_name_only_in_old_version() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fs::hard_link(fx.source.join("a"), fx.source.join("link"))?;
    fs::write(fx.source.join("duplicate"), CONTENT)?;
    fx.run().await?;
    for name in ["a", "link", "duplicate"] {
        fs::remove_file(fx.source.join(name))?;
    }
    fx.run().await?;
    fx.lose_local_copies().await?;
    let report = fx.accept(|n| Ok(n == 3)).await?;
    for name in ["a", "link", "duplicate"] {
        assert!(report.contains(&escaped_path(&fx.source.join(name))));
    }
    assert_eq!(fx.accepted()?, 1);
    assert_eq!(fx.seals(2)?, [(true, true)]);
    assert_eq!(
        fx.raw()?
            .query_one("SELECT shown_version FROM LostChunks", [], |r| r
                .get::<_, i64>(0))?,
        2
    );
    Ok(())
}

#[tokio::test]
async fn indirect_attribute_loss_is_identified() -> Result<()> {
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};
    let fx = Backup::with_destinations(1, None)?;
    let path = fx.source.join("a");
    fs::write(&path, b"")?;
    let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
    let snapshot = test_snapshot(name, &vec![42; 100 * 1024]);
    let hooks = Hooks {
        attribute_capture: Some(Arc::new(move |p| (p == path).then(|| snapshot.clone()))),
        ..Hooks::default()
    };
    HOOKS.scope(hooks, fx.run()).await?;
    fs::remove_file(fx.source.join("a"))?;
    fx.lose_local_copies().await?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(
        report
            .lines()
            .any(|l| l.contains("/a") && l.contains("attribute"))
    );
    assert!(fx.accepted()? > 0);
    Ok(())
}

#[tokio::test]
async fn surviving_source_or_uncounted_pack_saves_without_question() -> Result<()> {
    for source in [true, false] {
        let fx = Backup::with_destinations(1, None)?;
        fx.run().await?;
        let (hash, path) = fx.pack().await?;
        if source {
            fs::remove_file(path)?;
        } else {
            fx.catalog()?
                .record_pack_lost(hash, *fx.ids()?.first().context("disk")?)?;
            fs::remove_file(fx.source.join("a"))?;
        }
        fx.accept(no_question).await?;
        assert_eq!(fx.accepted()?, 0);
        assert_eq!(fx.seals(1)?, [(true, true)]);
        fx.assert_restore(1, CONTENT).await?;
    }
    Ok(())
}

#[tokio::test]
async fn unknown_s3_history_blocks_consent() -> Result<()> {
    let prefix = format!("accept-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(1, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    let hash = fx.lose_local_copies().await?;
    for id in fx.ids()? {
        fx.catalog()?.record_pack_lost(hash, id)?;
    }
    fs::remove_file(fx.source.join("a"))?;
    mock::shared().0.add_hook(move |req, _| {
        (req.key.starts_with(&prefix) && req.key.contains("/packs/") && req.method == "GET")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let error = fx
        .accept(|_| Ok(true))
        .await
        .err()
        .context("accepted despite denial")?;
    assert!(format!("{error:#}").contains("mock"), "{error:#}");
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}
