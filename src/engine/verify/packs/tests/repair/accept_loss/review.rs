use super::*;

#[tokio::test]
async fn deep_repair_names_the_unreadable_file_and_keeps_credit() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    let (hash, path) = fx.pack().await?;
    fs::remove_file(fx.source.join("a"))?;
    let report = crate::storage::local::BAD_BYTE
        .scope(16, fx.repair(Depth::Bytes))
        .await?;
    assert_eq!(fx.copies(*fx.ids()?.first().context("disk")?)?, [hash]);
    assert!(
        report
            .troubles
            .iter()
            .any(|s| s.contains(&escaped_path(&path)) && s.contains("move")),
        "{:?}",
        report.troubles
    );
    Ok(())
}

#[tokio::test]
async fn denied_histories_still_allow_writes_and_explain_a_failed_save() -> Result<()> {
    for refuse in [false, true] {
        let prefix = format!("cutoff-{:016x}", rand::random::<u64>());
        let fx = Backup::with_destinations(0, Some(&format!("s3://retained/bucket/{prefix}")))?;
        fx.run().await?;
        let keep = fx.encodings()?.first().context("first")?.0;
        for n in 0..8 {
            fs::write(fx.source.join("a"), format!("next {n}"))?;
            fx.run().await?;
        }
        let id = *fx.ids()?.first().context("bucket")?;
        let copies = fx.copies(id)?;
        assert_eq!(copies.len(), 9);
        for hash in copies {
            fx.catalog()?.record_pack_lost(hash, id)?;
        }
        let bucket = mock::retained();
        bucket.state().objects.retain(|k, _| {
            !k.starts_with(&prefix) || !k.contains("/packs/") || k.ends_with(&keep.to_hex())
        });
        bucket.add_hook(move |req, _| {
            if req.query.contains_key("versions")
                && req
                    .query
                    .get("prefix")
                    .is_some_and(|k| k.starts_with(&prefix))
            {
                return Some(Reply::error(403, "AccessDenied").into());
            }
            (refuse
                && req.method == "PUT"
                && req.key.starts_with(&prefix)
                && req.key.contains("/packs/"))
            .then(|| Reply::error(403, "QuotaExceeded").into())
        });
        let err = fx
            .accept(no_question)
            .await
            .err()
            .context("accepted unknown losses")?;
        assert!(format!("{err:#}").contains("ListBucketVersions"), "{err:#}");
        assert_eq!(fx.copies(id)?.len(), usize::from(!refuse));
        assert_eq!(fx.accepted()?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn independent_size_checks_overlap() -> Result<()> {
    let prefix = format!("parallel-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    fs::write(fx.source.join("b"), b"another pack")?;
    fx.run().await?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    mock::shared().0.add_hook(move |req, state| {
        if req.key.starts_with(&prefix) && req.method == "HEAD" && req.key.contains("/packs/") {
            let (send, wait) = tokio::sync::oneshot::channel();
            tx.send((send, state.answer(req))).ok()?;
            return Some(Answer::Await(wait));
        }
        None
    });
    let gate = async {
        let first = rx.recv().await.context("first head")?;
        let second = rx.recv().await.context("second head")?;
        for (send, reply) in [first, second] {
            send.send(reply)
                .map_err(|_| anyhow::anyhow!("head cancelled"))?;
        }
        anyhow::Ok(())
    };
    let hooks = Hooks {
        scan_workers: Some(2),
        ..Hooks::default()
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(gate, HOOKS.scope(hooks, fx.accept(no_question)))
    })
    .await
    .context("serial size checks")??;
    Ok(())
}

#[tokio::test]
async fn run_probes_an_absent_name_once_and_recognizes_its_return() -> Result<()> {
    let prefix = format!("return-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    let bucket = &mock::shared().0;
    let key = bucket
        .state()
        .objects
        .keys()
        .find(|k| k.starts_with(&prefix) && k.contains("/packs/"))
        .context("pack")?
        .clone();
    let bytes = bucket.state().objects.remove(&key).context("pack")?;
    fs::remove_file(fx.source.join("a"))?;
    fx.accept(|n| Ok(n == 1)).await?;
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let watched = counts.clone();
    let name = key.clone();
    bucket.add_hook(move |req, _| {
        if req.key == name {
            let [head, get] = &*watched;
            match req.method.as_str() {
                "HEAD" => head.fetch_add(1, Ordering::Relaxed),
                "GET" => get.fetch_add(1, Ordering::Relaxed),
                _ => return None,
            };
        }
        None
    });
    fx.run().await?;
    assert_eq!(counts.each_ref().map(|n| n.load(Ordering::Relaxed)), [1, 0]);
    assert_eq!(fx.accepted()?, 1);
    bucket.state().objects.insert(key, bytes);
    fx.run().await?;
    assert_eq!(fx.accepted()?, 0);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn a_conflict_supplies_a_chunk_without_blocking_an_unrelated_loss() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fs::write(fx.source.join("b"), b"lost")?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    for name in ["a", "b"] {
        fs::remove_file(fx.source.join(name))?;
    }
    let ids = fx.ids()?;
    let (pack, intents) = fx.propose(&ids)?;
    let intent = intents.first().context("intent")?;
    store_pack(&fx.store(0)?, &pack).await?;
    let path = fx.pack_path(0, intent.hash)?;
    let mut bytes = fs::read(&path)?;
    *bytes.first_mut().context("salt")? ^= 1;
    fs::write(&path, &bytes)?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(report.lines().any(|l| l.contains("conflict")
        && l.contains(&intent.hash.to_hex())
        && l.contains("dest0")));
    assert_eq!(fs::read(path)?, bytes);
    assert!(matches!(fx.catalog()?.write_intents(&ids)?.as_slice(),[i] if i.conflict));
    assert_eq!(fx.accepted()?, 1);
    let again = fx.accept(no_question).await?;
    assert!(
        again
            .lines()
            .any(|l| l.contains("conflict") && l.contains(&intent.hash.to_hex()))
    );
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn size_only_check_explains_undetected_damage_with_and_without_consent() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    let (_, path) = fx.pack().await?;
    let mut bytes = fs::read(&path)?;
    *bytes.get_mut(16).context("first encoding")? ^= 1;
    fs::write(&path, bytes)?;
    let report = fx.accept(no_question).await?;
    let command = "backup verify t --deep --repair";
    assert!(
        report
            .split_once("Nothing missing")
            .is_some_and(|(_, tail)| tail.contains(command))
    );
    fs::remove_file(path)?;
    fs::remove_file(fx.source.join("a"))?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(
        report
            .split_once("Loss accepted")
            .is_some_and(|(before, _)| before.contains(command))
    );
    Ok(())
}

#[tokio::test]
async fn report_accounts_for_removed_and_saved_copies_per_disk() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    let report = fx.accept(no_question).await?;
    for (disk, saved) in [("dest0", 1), ("dest1", 0)] {
        assert!(
            report.lines().any(|l| l.contains(disk)
                && l.contains("1 off record")
                && l.contains(&format!("{saved} saved"))),
            "{report}"
        );
    }
    assert!(report.contains("backup verify t --repair"));
    Ok(())
}

#[tokio::test]
async fn links_warn_at_the_link_and_a_fifo_is_not_read() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let dir = fx.source.join("sub\nfolder");
    fs::create_dir(&dir)?;
    fs::write(dir.join("child"), b"child")?;
    fs::write(dir.join("second"), b"second child")?;
    let leaf = fx.source.join("a");
    let fifo = fx.source.join("pipe");
    fs::write(&fifo, b"pipe")?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    for (path, name) in [(&dir, "folder"), (&leaf, "leaf")] {
        let moved = fx.root().join(name);
        fs::rename(path, &moved)?;
        std::os::unix::fs::symlink(moved, path)?;
    }
    fs::remove_file(&fifo)?;
    rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::RUSR)?;
    let report = fx.accept(|n| Ok(n == 4)).await?;
    for path in [dir, leaf] {
        let told = format!("There is a link at {}.", escaped_path(&path));
        assert_eq!(report.matches(&told).count(), 1, "{report}");
    }
    assert_eq!(fx.accepted()?, 4);
    Ok(())
}
