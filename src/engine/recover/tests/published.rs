use super::*;
use crate::engine::{format1::image_directory, testing::tree};

#[tokio::test]
async fn interrupted_loss_publication_recovers_each_head_as_written() -> Result<()> {
    let fx = fixture_of(1).await?;
    let path = fx.cfg.join("t.db");
    let db = rusqlite::Connection::open(&path)?;
    let disk = fx.dest(0)?;
    for hash in db
        .prepare("SELECT hash FROM Packs")?
        .query_map([], |r| r.get::<_, [u8; 32]>(0))?
    {
        let pack =
            crate::engine::testing::pack_path(disk, crate::storage::PackHash::from_bytes(hash?))?;
        fs::rename(
            &pack,
            fx.tmp.path().join(pack.file_name().context("pack name")?),
        )?;
    }
    fs::rename(fx.src.join("a.txt"), fx.tmp.path().join("aside"))?;
    // Publish the confirmed missing copy first. The next publication
    // is the one that carries the answer.
    let accept = async |yes: bool| {
        Box::pin(crate::engine::accept_loss::execute(
            &SqliteCatalog::open(&path)?,
            std::sync::Arc::new(CatalogLock::try_acquire(&fx.cfg, "t")?),
            &fx.phrase,
            &[],
            &mut Vec::new(),
            move |n| {
                assert_eq!(n, 1);
                Ok(yes)
            },
        ))
        .await
    };
    let declined = accept(false)
        .await
        .err()
        .context("accepted without consent")?;
    assert_eq!(declined.to_string(), "Nothing accepted.", "{declined:#}");
    let result = Box::pin(crate::engine::format1::with_stop("manifest", accept(true))).await;
    let err = result.err().context("send was not stopped")?;
    assert!(
        format!("{err:#}").contains("Stopped at manifest"),
        "{err:#}"
    );
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM Format1PublicationHeads WHERE state='pending' AND sent=0",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(
        db.query_one("SELECT count(*) FROM LostChunks", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    let before = fx
        .recover(&fx.other_host("before")?, disk, None, &fx.phrase)
        .await?;
    assert_eq!(before.accepted_losses, 0);
    let catalog = SqliteCatalog::open(&path)?;
    let lock = std::sync::Arc::new(CatalogLock::try_acquire(&fx.cfg, "t")?);
    Box::pin(crate::engine::format1::resume(&catalog, lock, Vec::new()))
        .await?
        .ensure_not_refused()?;
    let after = fx
        .recover(&fx.other_host("after")?, disk, None, &fx.phrase)
        .await?;
    assert_eq!(after.accepted_losses, 1);
    Ok(())
}

#[tokio::test]
async fn a_browse_credential_lists_files_without_the_content_pieces() -> Result<()> {
    use crate::{
        engine::format1::{Destination as Remote, ReadCredential},
        format1::{
            head::{Authority, Operation},
            text::KeyFile,
            tree::Epoch,
        },
    };
    let fx = fixture_of(1).await?;
    rusqlite::Connection::open(fx.cfg.join("t.db"))?
        .execute("UPDATE Versions SET label='2' WHERE version_id=1", [])?;
    run_in(&fx.cfg).await?;
    let key = KeyFile::load(&wkey::writer_path(&fx.cfg, "t"))?
        .into_current()
        .browse_credential(Epoch::new(1)?)?;
    let from = fx.dest(0)?.to_str().context("disk path")?;
    let remote = Remote::open(DestinationKind::Filesystem, from, key.backup()).await?;
    let head = remote
        .newest(Authority::Browse(&key), Operation::ReadOnly)
        .await?
        .context("missing head")?;
    let opened = remote
        .open_catalog(&head, ReadCredential::Browse(&key), fx.tmp.path())
        .await?;
    let names = opened
        .pieces
        .into_iter()
        .map(|p| hex::encode(p.hash))
        .collect::<std::collections::BTreeSet<_>>();
    let mut removed = 0;
    for shard in fs::read_dir(namespace_dir(fx.dest(0)?)?.join("catalog-pieces"))? {
        for file in fs::read_dir(shard?.path())? {
            let file = file?;
            if !names.contains(file.file_name().to_str().context("piece name")?) {
                fs::remove_file(file.path())?;
                removed += 1;
            }
        }
    }
    assert!(removed > 0);
    let scratch = fx.other_host("scratch")?;
    let absent = fx.tmp.path().join("absent");
    let from = ReadFrom {
        destination: from.to_owned(),
        selection: None.into(),
        reference: None,
    };
    let listing = from
        .browse(
            &absent,
            Some(&scratch),
            key,
            async |trusted| CONFIRMED(trusted),
            |names| {
                use crate::{db::sqlite::history::VersionRequest, engine::view::browse_snapshot};
                assert_eq!(browse_snapshot(names, None, None, None)?.version, 2);
                let missing =
                    browse_snapshot(names, VersionRequest::Label("missing".into()), None, None)
                        .err()
                        .context("unknown label was accepted")?;
                assert!(missing.to_string().contains("\"2\""), "{missing}");
                browse_snapshot(names, VersionRequest::Label("2".into()), None, None)
            },
        )
        .await?;
    assert_eq!(listing.version, 1);
    assert_eq!(listing.entries.len(), 2);
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.path == fx.src.join("a.txt"))
    );
    assert!(!absent.exists());
    assert_eq!(fs::read_dir(scratch)?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn installed_catalog_reports_accepted_losses_even_with_a_known_copy() -> Result<()> {
    let fx = fixture_of(1).await?;
    let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    assert_eq!(
        db.execute(
            "INSERT INTO LostChunks SELECT min(chunk_id),7,1 FROM Chunks",
            []
        )?,
        1
    );
    db.execute("UPDATE DestinationAttempts SET publication_fresh=1", [])?;
    drop(db);
    publish_losses(&fx, false).await?;
    let cfg = fx.other_host("losses")?;
    let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
    assert_eq!(recovered.accepted_losses, 1);
    let db = rusqlite::Connection::open(recovered.db_path)?;
    assert_eq!(
        db.query_one("SELECT accepted_at FROM LostChunks", [], |r| r
            .get::<_, i64>(0))?,
        7
    );
    Ok(())
}

async fn publish_losses(fx: &Fixture, compact: bool) -> Result<()> {
    // Publish the recorded state directly: another scan or a loss probe can
    // confirm the existing pack and legitimately clear this loss first.
    let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
    let backup = catalog.backup_id()?;
    let (created_at, profiles) = catalog.image_metadata()?;
    let metadata = crate::db::sqlite::images::Metadata {
        backup_id: backup.as_bytes().try_into()?,
        created_at,
        minimum_release: "0.6.0",
        profiles: &profiles,
    };
    let publication = crate::engine::format1::Publish {
        catalog: &catalog,
        lock: std::sync::Arc::new(CatalogLock::try_acquire(&fx.cfg, "t")?),
        images: image_directory(catalog.db_path()),
        metadata: &metadata,
        now: created_at,
        compact,
    };
    publication.run().await?.ensure_not_refused()
}

#[tokio::test]
async fn recovery_preserves_an_accepted_chunk_that_has_no_place() -> Result<()> {
    let fx = fixture_of(1).await?;
    let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    // Model a catalog that had already lost the map before acceptance.
    let chunk: i64 = db.query_one(
        "INSERT INTO Chunks(hash,size) VALUES(randomblob(32),14) RETURNING chunk_id",
        [],
        |r| r.get(0),
    )?;
    db.execute(
        "INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,?,14,1,1)",
        [chunk],
    )?;
    assert_eq!(
        db.execute(
            "UPDATE Entries SET content_id=? WHERE name=CAST('a.txt' AS BLOB)",
            [db.last_insert_rowid()],
        )?,
        1
    );
    db.execute("INSERT INTO LostChunks VALUES(?,9000000000,1)", [chunk])?;
    db.execute_batch(
        "DELETE FROM HeldVersions;
         UPDATE DestinationAttempts SET publication_fresh=1;",
    )?;
    drop(db);
    publish_losses(&fx, true).await?;
    let cfg = fx.other_host("no-place")?;
    let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
    assert_eq!(recovered.accepted_losses, 1);
    let db = rusqlite::Connection::open(recovered.db_path)?;
    assert_eq!(
        db.query_one(
            "SELECT chunk_id,accepted_at FROM LostChunks LEFT JOIN Encodings USING(chunk_id)
             WHERE enc_id IS NULL",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        )?,
        (chunk, 9_000_000_000)
    );
    Ok(())
}

#[tokio::test]
async fn a_returned_pack_opens_after_compaction_and_recovery_without_a_holding() -> Result<()> {
    let fx = fixture_of(1).await?;
    let path = fx.cfg.join("t.db");
    let catalog = SqliteCatalog::open(&path)?;
    let db = rusqlite::Connection::open(&path)?;
    let (id, hash, dest) = db.query_one(
        "SELECT pack_id,hash,dest_id FROM Packs JOIN PackCopies USING(pack_id) LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get::<_, [u8; 32]>(1)?, r.get(2)?)),
    )?;
    let hash = crate::storage::PackHash::from_bytes(hash);
    let pack = crate::engine::testing::pack_path(fx.dest(0)?, hash)?;
    let away = fx.tmp.path().join("away");
    fs::rename(&pack, &away)?;
    catalog.record_pack_lost(hash, dest)?;
    db.execute(
        "INSERT INTO LostChunks SELECT min(chunk_id),-9000000000,1 FROM PackEntries
         JOIN Encodings USING(enc_id) WHERE pack_id=?",
        [id],
    )?;
    catalog.reclaim_orphan_pack(id)?;
    drop(db);
    drop(catalog);
    publish_losses(&fx, true).await?;
    let cfg = fx.other_host("returned")?;
    let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
    assert_eq!(recovered.accepted_losses, 1);
    let db = rusqlite::Connection::open(recovered.db_path)?;
    assert_eq!(
        db.query_one(
            "SELECT accepted_at, (SELECT count(*) FROM HeldVersions),
                    (SELECT count(*) FROM PackCopies WHERE pack_id=?)
             FROM LostChunks",
            [id],
            |r| Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?
            ))
        )?,
        (-9_000_000_000, 0, 0)
    );
    drop(db);
    fs::rename(away, pack)?;
    let out = fx.tmp.path().join("out");
    fx.restore_version(&cfg, &out, Some(1)).await?;
    assert_eq!(tree(&out.join(fx.src.strip_prefix("/")?))?, tree(&fx.src)?);
    Ok(())
}

#[tokio::test]
async fn every_kept_version_restores_from_one_image_pair() -> Result<()> {
    let fx = fixture().await?;
    let first = tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    fs::write(fx.src.join("a.txt"), b"edited")?;
    fs::write(fx.src.join("new"), b"added")?;
    run_in(&fx.cfg).await?;
    let edited = tree(&fx.src)?;
    fs::remove_file(fx.src.join("dir/b.bin"))?;
    run_in(&fx.cfg).await?;
    let deleted = tree(&fx.src)?;
    fs::remove_dir_all(&fx.cfg)?;
    fs::remove_dir_all(&fx.src)?;
    fs::remove_dir_all(fx.dest(1)?)?;
    let from = fx.dest(0)?;
    let dir = head_dir(&namespace_dir(from)?)?;
    for n in 1..=3 {
        fs::remove_file(dir.join(format!("{n:020}")))?;
    }
    let cfg = fx.other_host("restored")?;
    let recovered = fx.recover(&cfg, from, None, &fx.phrase).await?;
    assert_eq!((recovered.version, recovered.generation), (4, 4));
    let db = SqliteCatalog::open_to_read(&recovered.db_path)?;
    assert!(db.destinations()?.iter().all(|d| d.heads.acked_gen == 0));
    drop(db);
    for (n, expect) in (1..=4).zip([&first, &first, &edited, &deleted]) {
        let out = fx.tmp.path().join(format!("out-{n}"));
        fx.restore_version(&cfg, &out, Some(n)).await?;
        assert_eq!(tree(&out.join(fx.src.strip_prefix("/")?))?, *expect);
    }
    Ok(())
}

#[tokio::test]
async fn a_head_with_the_wrong_extent_installs_nothing() -> Result<()> {
    let fx = fixture_of(1).await?;
    let cfg = fx.other_host("bad-head")?;
    let from = fx.dest(0)?;
    let path = head_dir(&namespace_dir(from)?)?.join("00000000000000000001");
    let head = fs::read(&path)?;
    for len in [head.len() - 1, head.len() + 1] {
        let mut bytes = head.clone();
        bytes.resize(len, 0);
        overwrite(&path, &bytes)?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_damaged_piece_installs_nothing() -> Result<()> {
    let fx = fixture_of(1).await?;
    let cfg = fx.other_host("bad-piece")?;
    let from = fx.dest(0)?;
    let path = first_file_below(&namespace_dir(from)?.join("catalog-pieces"))?;
    let mut data = fs::read(&path)?;
    *data.last_mut().context("empty piece")? ^= 1;
    overwrite(&path, &data)?;
    assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
    nothing_in(&cfg)
}

#[tokio::test]
async fn recovery_replaces_displaced_images_only_on_install() -> Result<()> {
    let fx = fixture_of(1).await?;
    let cfg = fx.other_host("new-host")?;
    let dir = image_directory(&cfg.join("t.db"));
    fs::create_dir(&dir)?;
    for name in ["names.db", "content.db", "unrelated"] {
        fs::write(dir.join(name), b"left before recovery")?;
    }
    let from = fx.dest(0)?;
    assert!(
        Recovery::begin(&cfg, "t")?
            .recover(
                &from.to_string_lossy(),
                None,
                || Ok(Zeroizing::new(fx.phrase.clone())),
                |_| Ok(false)
            )
            .await
            .is_err()
    );
    assert_eq!(fs::read_dir(&dir)?.count(), 3);
    fx.recover(&cfg, from, None, &fx.phrase).await?;
    assert_eq!(fs::read_dir(&dir)?.count(), 1);
    assert_eq!(fs::read(dir.join("unrelated"))?, b"left before recovery");
    Ok(())
}

#[tokio::test]
async fn a_disk_away_for_a_run_is_not_rolled_back_after_recovery() -> Result<()> {
    let fx = fixture().await?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"only on the first disk")?;
    run_in(&fx.cfg).await?;
    let cfg = fx.other_host("recovered")?;
    let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
    assert_eq!(recovered.generation, 2);
    fs::rename(away, fx.dest(1)?)?;
    let status =
        crate::engine::status::status(&cfg, "t", jiff::Timestamp::now().as_second(), None, None)?;
    let sibling = status.catalog.destinations.get(1).context("second disk")?;
    assert_eq!(sibling.publication.floor_gen, Some(1));
    assert!(!sibling.sealed_latest);
    let report = crate::engine::verify::verify(&cfg, "t", None).await?;
    assert!(
        matches!(
            report.heads.get(1).map(|head| &head.state),
            Some(crate::engine::verify::HeadState::Current {
                generation: 1,
                ahead: false,
                ..
            })
        ),
        "{:?}",
        report.heads
    );
    Ok(())
}

#[tokio::test]
async fn a_late_sibling_preserves_every_version_without_giving_it_credit() -> Result<()> {
    let fx = fixture().await?;
    run_in(&fx.cfg).await?;
    fs::write(fx.src.join("a.txt"), b"edited")?;
    run_in(&fx.cfg).await?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    let cfg = fx.other_host("recovered")?;
    fx.recover(&cfg, fx.dest(0)?, Some(3), &fx.phrase).await?;
    fs::rename(away, fx.dest(1)?)?;
    assert!(
        SqliteCatalog::open_to_read(&cfg.join("t.db"))?
            .destinations()?
            .iter()
            .all(|d| d.heads.acked_gen == 0)
    );
    run_in(&cfg).await?;
    assert!(
        SqliteCatalog::open_to_read(&cfg.join("t.db"))?
            .destinations()?
            .iter()
            .all(|d| d.heads.acked_gen == 4)
    );
    for (version, bytes) in [(2, b"the first file".as_slice()), (3, b"edited".as_slice())] {
        assert_eq!(
            fx.restored(
                &cfg,
                &fx.tmp.path().join(format!("out-{version}")),
                Some(version)
            )
            .await?
            .0,
            bytes
        );
    }
    Ok(())
}

#[tokio::test]
async fn recover_progress_counts_only_the_current_attempt() -> Result<()> {
    let fx = fixture_of(1).await?;
    let cfg = fx.other_host("progress")?;
    let from = fx.dest(0)?.to_string_lossy();
    let progress = std::sync::Arc::new(Progress::default());
    let pause = std::sync::Arc::new(PiecePause {
        started: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let recovery = Recovery::begin(&cfg, "t")?.with_progress(Some(progress.clone()));
    let job = READER_PIECE_PAUSE.scope(
        pause.clone(),
        recovery.recover(
            &from,
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            CONFIRMED,
        ),
    );
    tokio::pin!(job);
    for attempt in 1..=2 {
        tokio::select! { ()=pause.started.notified()=>{}, _=&mut job=>anyhow::bail!("assembly ended early") };
        let snapshot = progress.snapshot().context("missing progress")?;
        assert_eq!(snapshot.done, crate::engine::progress::Count::default());
        let count = snapshot.items.context("no piece count")?;
        assert!(count >= 2);
        if attempt == 1 {
            fs::write(fx.src.join("a.txt"), b"changed")?;
            run_in(&fx.cfg).await?;
        }
        for i in 0..count {
            if i > 0 {
                tokio::select! { ()=pause.started.notified()=>{}, _=&mut job=>anyhow::bail!("missing piece") };
            }
            pause.resume.notify_one();
        }
    }
    assert_eq!(job.await?.generation, 2);
    assert!(progress.snapshot().is_none());
    Ok(())
}
