use super::*;
use crate::engine::prune::preflight::tests::r2;

mod creation;

#[tokio::test]
async fn a_confirmation_alone_is_not_a_successful_policy_deferral() -> Result<()> {
    let fx = single_site("mock").await?;
    let name = piece(&fx, b"dated")?;
    serve(&fx, move |r, _| {
        (r.key == name && r.query.contains_key("retention")).then(|| dated(10).into())
    });
    let (_, first) = command(&fx, 0, &[]).await?;
    ensure!(destination(&first)["timed"] == 1, "{first}");
    let dest = remote(&fx)?;
    let path = fx.config.join("t.db");
    let inject = move |point| {
        // The sweep is over: only the pending-set and exit checks see this row.
        if point == Point::AfterHeads {
            SqliteCatalog::open(&path)?.record_version_delete(
                dest.id,
                dest.ident.context("marker")?,
                &ObjectKey::CatalogPiece(BlobDigest::of(b"still pending")),
                0,
                ID,
            )?;
        }
        Ok(())
    };
    let (code, doc) = HOOK
        .scope(Box::new(inject), command(&fx, 11, POLICY))
        .await?;
    assert!(
        code == 1
            && destination(&doc)["confirmations"] == 1
            && destination(&doc)["blockers"] == 0
            && doc
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && fx.catalog()?.status()?.completed == 3,
        "{doc}"
    );
    Ok(())
}

#[tokio::test]
async fn dated_heads_release_the_policy_with_the_packs() -> Result<()> {
    cycles(single_site("mock").await?, Peer::None).await
}

#[tokio::test]
async fn dated_heads_release_the_disk_retirements_too() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    cycles(fx, Peer::Disk).await
}

#[tokio::test]
async fn dated_heads_release_the_policy_beside_locked_r2_heads() -> Result<()> {
    r2_cycles(true).await
}

#[tokio::test]
async fn dated_heads_release_the_policy_beside_unlocked_r2_heads() -> Result<()> {
    r2_cycles(false).await
}

async fn r2_cycles(locked: bool) -> Result<()> {
    let _guard = r2::BUCKET.lock().await;
    let fx = r2_fixture(locked).await?;
    Box::pin(cycles(fx, Peer::R2 { locked })).await
}

async fn r2_fixture(locked: bool) -> Result<Fixture> {
    use crate::storage::s3::mock::ACCOUNT;
    r2::answers(move |r, s| s.r2_rule(r, |name| locked && name.contains("/heads/")));
    let fx = Fixture::with_hosts(&["mock", "cloud"])?;
    let cloud = format!("s3://cloud/bucket/{}", fx.prefix);
    crate::engine::testing::set_destinations(
        &fx.config,
        "t",
        &[Path::new(&fx.target), Path::new(&cloud)],
    )?;
    fx.history().await?;
    writeln!(
        fs::OpenOptions::new().append(true).open(fx.admin()?)?,
        "  cloud:\n    endpoint: https://{ACCOUNT}\n    region: auto\n    \
         access_key: ADMIN\n    secret_key: private-secret"
    )?;
    Ok(fx)
}

#[tokio::test]
async fn dated_heads_need_no_scheduling_hint() -> Result<()> {
    let fx = single_site("mock").await?;
    serve(&fx, |r, _| {
        r.query.contains_key("retention").then(|| dated(10).into())
    });
    let (code, first) = command(&fx, 0, &["--keep-last", "2"]).await?;
    ensure!(code == 0 && destination(&first)["timed"] == 4, "{first}");
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    assert_eq!(
        db.execute("DELETE FROM Config WHERE name='prune_dated_head_wait'", [])?,
        0
    );
    let (code, done) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 0
            && fx.catalog()?.status()?.completed == 1
            && pending(&fx)?.is_empty()
            && retiring(&fx)?.is_empty(),
        "{done}"
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_head_attempt_is_proved_again_before_selection() -> Result<()> {
    let fx = single_site("mock").await?;
    serve(&fx, |r, _| {
        r.query.contains_key("retention").then(|| dated(10).into())
    });
    let (code, first) = command(&fx, 0, &["--keep-last", "2"]).await?;
    ensure!(code == 0 && destination(&first)["timed"] == 4, "{first}");
    let attempt = pending(&fx)?.pop().context("missing timed head")?.attempt;
    let (code, cancelled) = command(
        &fx,
        1,
        &[
            "--abandon-delete",
            &remote(&fx)?.id.to_string(),
            &attempt.to_string(),
        ],
    )
    .await?;
    ensure!(code == 0 && pending(&fx)?.len() == 3, "{cancelled}");
    let (code, done) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 0
            && fx.catalog()?.status()?.completed == 1
            && pending(&fx)?.is_empty()
            && retiring(&fx)?.is_empty(),
        "{done}"
    );
    Ok(())
}

#[tokio::test]
async fn a_stop_before_withholding_disk_work_is_not_a_completed_wait() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    serve(&fx, |r, _| {
        r.query.contains_key("retention").then(|| dated(10).into())
    });
    let stop = |point| {
        ensure!(point != Point::AfterHeads, "stop before pack cleanup");
        Ok(())
    };
    let (code, first) = HOOK
        .scope(Box::new(stop), command(&fx, 0, &["--keep-last", "2"]))
        .await?;
    let waits = pending(&fx)?;
    ensure!(
        code == 1
            && first
                .get("error")
                .and_then(Value::as_str)
                .is_some_and(|error| error.contains("stop before pack cleanup"))
            && retiring(&fx)?.len() == 2
            && !waits.is_empty()
            && waits
                .iter()
                .all(|r| matches!(r.wait, Some(DeleteWait::Timed(_)))),
        "{first}"
    );
    let (code, done) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 1
            && done
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && fx.catalog()?.status()?.completed == 2
            && pending(&fx)?.is_empty()
            && retiring(&fx)?.is_empty(),
        "{done}"
    );
    Ok(())
}

#[tokio::test]
async fn a_disk_dispatch_interrupted_beside_timed_packs_requires_another_pass() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    serve(&fx, |r, _| {
        (r.key.contains("/packs/") && r.query.contains_key("retention")).then(|| dated(10).into())
    });
    let stop = |point| {
        ensure!(point != Point::BeforePackRequest, "disk dispatch stopped");
        Ok(())
    };
    let (code, first) = HOOK
        .scope(Box::new(stop), command(&fx, 0, &["--keep-last", "2"]))
        .await?;
    ensure!(
        // The bucket after the disk counted on its credit: nothing is sent or
        // dated there in this pass.
        code == 1
            && site(&first)["timed"] == 0
            && site(&first)["deferred_packs"] == 1
            && destination(&first)["reasons"]
                .to_string()
                .contains("disk dispatch stopped"),
        "{first}"
    );
    let (code, done) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 1
            && done
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && fx.catalog()?.status()?.completed == 2
            && pending(&fx)?.is_empty()
            && retiring(&fx)?.is_empty(),
        "{done}"
    );
    Ok(())
}

enum Peer {
    None,
    Disk,
    R2 { locked: bool },
}

/// The retired packs at the destination with the dated heads.
fn retiring_here(fx: &Fixture) -> Result<usize> {
    let id = remote(fx)?.id;
    Ok(retiring(fx)?.iter().filter(|(at, _)| *at == id).count())
}

async fn cycles(fx: Fixture, peer: Peer) -> Result<()> {
    let locked = matches!(peer, Peer::R2 { locked: true });
    let mut expired = BTreeSet::new();
    for start in [0, 400] {
        if start != 0 {
            for bytes in [b"fourth".as_slice(), b"fifth"] {
                fs::write(&fx.file, bytes)?;
                fx.run().await?;
            }
        }
        // Standing R2 refusals trigger cleanup before the next mark. The
        // previous cycle's retained heads still have their original date.
        let until = start + 300;
        let bad = serve(&fx, move |r, _| {
            r.query
                .contains_key("retention")
                .then(|| dated(if expired.contains(&r.key) { 300 } else { until }).into())
        });
        let (code, wait) = command(&fx, start, &["--keep-last", "2"]).await?;
        let remote = match peer {
            Peer::None => destination(&wait),
            Peer::Disk => {
                assert_eq!(destination(&wait)["packs"], 0, "{wait}");
                assert_eq!(destination(&wait)["preserved_packs"], 1, "{wait}");
                site(&wait)
            }
            Peer::R2 { locked } => {
                let locks = site(&wait)["locked_count"].as_u64().context("R2 locks")?;
                assert_eq!(locks != 0, locked, "{wait}");
                if !locked {
                    assert_eq!(site(&wait)["packs"], 0, "{wait}");
                    assert_eq!(site(&wait)["preserved_packs"], 1, "{wait}");
                }
                destination(&wait)
            }
        };
        let prior = if locked && start != 0 { 2 } else { 0 };
        let sites = if matches!(peer, Peer::None) { 1 } else { 2 };
        assert!(
            code == 0
                && remote["waiting_for_heads"] == true
                && remote["earliest_retry"] == NOW + start + 300
                && wait.pointer("/summary/selection_deferred") == Some(&json!(false))
                && retiring_here(&fx)? == prior + 1
                && retiring(&fx)?.len() == sites * (prior + 1)
                && pending(&fx)?
                    .iter()
                    .all(|row| matches!(row.key, ObjectKey::Format1Head(_))),
            "{wait}"
        );
        let (code, done) = after_expiry(&fx, start + 301, matches!(peer, Peer::Disk)).await?;
        assert!(
            code == 0
                && done.pointer("/summary/versions") == Some(&json!(1))
                && fx.catalog()?.status()?.completed == 1
                && pending(&fx)?.is_empty()
                && retiring_here(&fx)? == if locked { prior + 2 } else { 0 }
                && bad.load(Ordering::Relaxed) == 0,
            "{done}"
        );
        // An R2 refusal keeps both copies even after the date expires.
        let left = retiring(&fx)?.len();
        assert_eq!(left != 0, locked, "{done}");
        if locked {
            assert_eq!(left, 2 * (prior + 2));
            for at in [site(&done), destination(&done)] {
                assert_eq!(at["preserved_packs"], prior + 2, "{done}");
            }
        }
        expired = objects(&shared().0, &fx.prefix).into_keys().collect();
    }
    Ok(())
}

async fn after_expiry(fx: &Fixture, at: u64, disk: bool) -> Result<(u8, Value)> {
    let (code, done) = command(fx, at, POLICY).await?;
    if !disk {
        return Ok((code, done));
    }
    // A disk has no dated intent. Its pin left the same durable state as
    // a stop before pack cleanup. Settle both copies before a new selection.
    assert!(
        code == 1
            && done
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && done.pointer("/summary/versions") == Some(&json!(0))
            && destination(&done)["packs"] == 1
            && site(&done)["packs"] == 1
            && fx.catalog()?.status()?.completed == 2
            && pending(fx)?.is_empty()
            && retiring(fx)?.is_empty(),
        "{done}"
    );
    command(fx, at + 1, POLICY).await
}
