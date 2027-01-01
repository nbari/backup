use super::*;
use crate::{
    db::sqlite::{EncodingSource, PackEntry},
    engine::{
        recover::Recovery,
        testing::{namespace_dir, seal_pack},
    },
    format1::chunk::{MAX_ENCODING_LEN, MIN_ENCODING_LEN},
    storage::{
        ObjectKey,
        local::LocalStore,
        s3::{mock, names::Root},
        spool::Scratch,
        store_pack,
    },
    utils::{chunk::MAX_CHUNK_LEN, cutter::uncut_bytes},
};
use anyhow::Context as _;
use rusqlite::{Connection, params};
use std::sync::PoisonError;

#[tokio::test]
#[ignore = "manual restore timing comparison"]
async fn restore_time_many_small_files() -> Result<()> {
    let fx = backup(1)?;
    for index in 0..2_000 {
        fx.put(
            &format!("small-{index:04}"),
            format!("small file content {index}").as_bytes(),
        )?;
    }
    fx.run().await?;
    let out = fx.out("many-small-files");
    let start = std::time::Instant::now();
    let report = fx.restore_all(&out).await?;
    println!("restore 2000 files: {:.3} s", start.elapsed().as_secs_f64());
    assert!(report.is_complete(), "{report:?}");
    Ok(())
}

pub(super) fn encoding(fx: &Fixture, content: &[u8], seq: u64) -> Result<EncodingSource> {
    let catalog = fx.catalog()?;
    let manifest = catalog.content_manifest(&fx.id(content))?;
    let chunk = catalog
        .manifest_page(&manifest, seq)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing chunk {seq}"))?;
    assert_eq!(chunk.seq, seq);
    catalog
        .encoding_sources(chunk.hash, (0, 0))?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("missing encoding of chunk {seq}"))
}

pub(super) fn pack_path(fx: &Fixture, dest: usize, encoding: &EncodingSource) -> Result<PathBuf> {
    let dest = fx
        .dests
        .get(dest)
        .ok_or_else(|| anyhow!("no destination {dest}"))?;
    crate::engine::testing::pack_path(dest, encoding.pack)
}

pub(super) fn damage_encoding(path: &Path, encoding: &EncodingSource) -> Result<()> {
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut byte = [0];
    file.read_exact_at(&mut byte, encoding.offset)?;
    let [prior] = byte;
    file.write_all_at(&[prior ^ 1], encoding.offset)?;
    Ok(())
}

#[tokio::test]
async fn unchanged_and_changed_versions_restore_their_content() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"original bytes")?;
    fx.run().await?;
    fx.run().await?;

    let catalog = fx.catalog()?;
    assert_eq!(catalog.latest_version()?, Some(2));
    assert_eq!(catalog.count_rows("Contents")?, 1);
    assert_eq!(catalog.count_rows("PackCopies")?, 1);
    assert_eq!(catalog.count_file_entries()?, 1);

    fx.put("file", b"changed bytes")?;
    fx.run().await?;
    assert_eq!(catalog.latest_version()?, Some(3));
    assert_eq!(catalog.count_rows("Contents")?, 2);
    assert_eq!(catalog.count_rows("PackCopies")?, 2);
    assert_eq!(catalog.count_file_entries()?, 2);
    fs::remove_file(fx.src.join("file"))?;

    for (version, bytes) in [
        (1, b"original bytes".as_slice()),
        (2, b"original bytes"),
        (3, b"changed bytes"),
    ] {
        let out = fx.out(&format!("version-{version}"));
        let report = fx.restore(&out, None, Some(version), false).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read(fx.restored(&out, "file"))?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn a_tampered_pack_fails_only_files_that_need_the_damaged_chunk() -> Result<()> {
    let fx = backup(1)?;
    let byte = uncut_bytes(&fx.naming_key)
        .next()
        .context("missing fixture byte")?;
    let mut large = vec![byte; MAX_CHUNK_LEN];
    large.extend(b"damaged tail");
    fx.put("bad", &large)?;
    fx.put("good", b"intact")?;
    fx.put("empty", b"")?;
    fx.run().await?;
    let tail = encoding(&fx, &large, 1)?;
    damage_encoding(&pack_path(&fx, 0, &tail)?, &tail)?;

    let out = fx.out("out");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.selected, report.restored), (3, 2));
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert_eq!(*path, fx.src.join("bad"));
    assert!(reason.contains("encoding hash does not match"), "{reason}");
    assert_eq!(
        tree(&fx.restored(&out, ""))?,
        BTreeMap::from([
            (PathBuf::from("good"), b"intact".to_vec()),
            (PathBuf::from("empty"), Vec::new()),
        ])
    );
    Ok(())
}

#[tokio::test]
async fn issue_70_restore_counts_staging_before_retry_even_if_file_fails() -> Result<()> {
    use crate::engine::{
        progress::Count,
        restore::packs::{Event, WATCH},
    };

    let fx = backup(2)?;
    let byte = uncut_bytes(&fx.naming_key)
        .next()
        .context("missing fixture byte")?;
    let mut large = vec![byte; MAX_CHUNK_LEN];
    large.extend(b"tail of the selected file");
    fx.put("file", &large)?;
    fx.run().await?;
    let head = encoding(&fx, &large, 0)?;
    let tail = encoding(&fx, &large, 1)?;
    assert_eq!(
        head.pack, tail.pack,
        "retry must revisit a partly read pack"
    );
    damage_encoding(&pack_path(&fx, 0, &tail)?, &tail)?;
    let size = large.len() as u64;

    for succeeds in [true, false] {
        if !succeeds {
            damage_encoding(&pack_path(&fx, 1, &tail)?, &tail)?;
        }
        let progress = Arc::new(Progress::default());
        let samples = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = samples.clone();
        let counts = progress.clone();
        let watch = Arc::new(move |event, hash| {
            if event == Event::Decoded
                && hash == head.pack
                && let Some(snapshot) = counts.snapshot()
            {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(snapshot.done);
            }
        });
        let selected = select(&fx.cfg, "t", None, None)?.context("missing version")?;
        let options = RestoreOptions {
            into: fx.out(if succeeds { "retry-good" } else { "retry-bad" }),
            temp_dir: None,
            overwrite: false,
            wider_modes: false,
        };
        let report = WATCH
            .scope(
                watch,
                restore_reporting(selected, fx.words()?, &options, Some(&progress)),
            )
            .await?;
        let samples = samples.lock().unwrap_or_else(PoisonError::into_inner);
        let staged = Count {
            items: 0,
            bytes: MAX_CHUNK_LEN as u64,
        };
        let last = Count {
            items: 0,
            bytes: if succeeds { size } else { staged.bytes },
        };
        assert_eq!(samples.as_slice(), &[staged, last]);
        assert_eq!(report.is_complete(), succeeds, "{report:?}");
        let after = progress
            .counting_snapshot()
            .context("missing final restore progress")?;
        assert_eq!(
            (after.items, after.bytes, after.done),
            (
                Some(1),
                Some(size),
                Count {
                    bytes: last.bytes,
                    items: u64::from(succeeds)
                }
            )
        );
    }
    Ok(())
}

#[tokio::test]
async fn packs_are_read_from_the_second_destination_with_or_without_a_record() -> Result<()> {
    let fx = backup(2)?;
    let content = b"stored at both destinations";
    fx.put("file", content)?;
    fx.run().await?;
    let entry = encoding(&fx, content, 0)?;
    fs::remove_file(pack_path(&fx, 0, &entry)?)?;

    let conn = Connection::open(fx.cfg.join("t.db"))?;
    let dests = fx.destination_ids()?;
    assert_eq!(entry.holders, dests);
    let [first, second] = dests.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    for unrecorded in [false, true] {
        if unrecorded {
            conn.execute("DELETE FROM PackCopies WHERE dest_id = ?1", [second])?;
        }
        let out = fx.out(if unrecorded { "unrecorded" } else { "recorded" });
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, usize::from(unrecorded));
        assert_eq!(fs::read(fx.restored(&out, "file"))?, content);
        let holders = if unrecorded { &[*first][..] } else { &dests };
        assert_eq!(encoding(&fx, content, 0)?.holders, holders);
    }
    Ok(())
}

#[tokio::test]
async fn a_pack_cut_short_uses_the_other_destination_or_leaves_the_file_unpublished() -> Result<()>
{
    let fx = backup(2)?;
    let content = b"stored at both destinations";
    fx.put("file", content)?;
    fx.run().await?;
    let entry = encoding(&fx, content, 0)?;
    let truncate = |index| -> Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .open(pack_path(&fx, index, &entry)?)?
            .set_len(entry.offset + entry.digest.len - 1)?;
        Ok(())
    };
    truncate(0)?;
    let out = fx.out("fallback");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.unrecorded, 0);
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);

    truncate(1)?;
    let out = fx.out("short-packs");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.selected, report.restored, report.bytes), (1, 0, 0));
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert_eq!(*path, fx.src.join("file"));
    for dest in &fx.dests {
        assert!(
            reason.contains(&format!("{}: pack", escaped_path(dest))),
            "{reason}"
        );
    }
    assert_eq!(reason.matches("cannot read bytes").count(), 2, "{reason}");
    assert_eq!(fs::read_dir(fx.restored(&out, ""))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_chunk_can_use_another_encoding_when_its_first_key_cannot_open() -> Result<()> {
    let fx = backup(1)?;
    let content = b"same chunk under two keys";
    fx.put("file", content)?;
    fx.run().await?;
    let first = encoding(&fx, content, 0)?;

    let catalog = fx.catalog()?;
    let scratch = Scratch::new(&fx.cfg);
    let (pack, proposal) = seal_pack(&catalog, &scratch, &[&content[..]])?;
    let dests = fx.destination_ids()?;
    let intents = catalog.propose_pack(&proposal, &dests)?;
    let [intent] = intents.as_slice() else {
        return Err(anyhow!("expected one pack intent"));
    };
    let [dest] = fx.dests.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "UPDATE SessionWraps SET wrapped = zeroblob(length(wrapped))
         WHERE session_id = (SELECT session_id FROM Keys WHERE key_id = ?1)",
        [first.key_id],
    )?;

    let out = fx.out("alternate-encoding");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);

    // The first encoding fails at the destination and the second fails
    // before it is read. The failed restore should report both reasons.
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "UPDATE Encodings SET enc_len = ?1 WHERE enc_id != ?2",
        params![i64::try_from(MIN_ENCODING_LEN - 1)?, first.cursor.0],
    )?;
    let out = fx.out("both-encodings-fail");
    let report = fx.restore_all(&out).await?;
    let [(_, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert!(
        reason.contains(&format!("{}: pack {}", escaped_path(dest), first.pack)),
        "{reason}"
    );
    assert!(reason.contains("invalid encoding length"), "{reason}");
    assert!(!fx.restored(&out, "file").exists());
    Ok(())
}

#[tokio::test]
async fn a_range_out_of_bounds_is_refused_before_reading_the_pack() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"intact")?;
    fx.run().await?;
    let conn = Connection::open(fx.cfg.join("t.db"))?;
    // Point the recorded holder at a store that records attempted reads.
    let (mock, _) = mock::shared();
    let prefix = format!("range-bounds-{:032x}", rand::random::<u128>());
    conn.execute(
        "UPDATE Destinations SET kind = 's3', target = ?1",
        [format!("s3://mock/bucket/{prefix}")],
    )?;
    for len in [MIN_ENCODING_LEN - 1, MAX_ENCODING_LEN + 1] {
        conn.execute("UPDATE Encodings SET enc_len = ?1", [i64::try_from(len)?])?;
        let out = fx.out(&format!("invalid-{len}"));
        let report = fx.restore_all(&out).await?;
        let [(_, reason)] = report.failed.as_slice() else {
            return Err(anyhow!("unexpected restore result: {report:?}"));
        };
        assert!(
            reason.contains(&format!("invalid encoding length {len}")),
            "{reason}"
        );
        assert!(!fx.restored(&out, "file").exists());
    }
    // The restore asks the destination for its marker and its heads first.
    assert!(
        !mock
            .state()
            .log
            .iter()
            .any(|line| line.contains(&prefix) && line.contains("/packs/"))
    );
    Ok(())
}

#[tokio::test]
async fn planned_restore_classifies_only_unresolved_chunks_as_accepted_loss() -> Result<()> {
    let fx = backup(1)?;
    let (first, second) = (b"accepted".as_slice(), b"unaccepted".as_slice());
    let first_pack = pack_chunks(&fx, &[first]).await?;
    let second_pack = pack_chunks(&fx, &[second]).await?;
    put_manifest(&fx, "file", &[first, second])?;
    record_pack_layout(&fx)?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    let accept = |hash: &crate::utils::chunk::ChunkHash| {
        db.execute(
            "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks WHERE hash = ?1",
            [hash.as_bytes()],
        )
    };
    accept(&crate::utils::chunk::ChunkHash::of(first, &fx.naming_key))?;

    let healthy = fx.restore_all(&fx.out("healthy")).await?;
    assert_eq!(healthy.restored, 1);
    assert_eq!(healthy.files_with_accepted_loss, 0);

    let dest = fx.dests.first().context("Missing destination")?;
    let remove = |hash| -> Result<()> {
        Ok(fs::remove_file(crate::engine::testing::pack_path(
            dest, hash,
        )?)?)
    };
    remove(second_pack.hash)?;
    let out = fx.out("unaccepted-gap");
    let report = fx.restore_all(&out).await?;
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.files_with_accepted_loss, 0, "{report:?}");
    assert!(
        report
            .failed
            .iter()
            .any(|(_, reason)| reason.contains("chunk 1"))
    );
    assert!(!fx.restored(&out, "file").exists());

    remove(first_pack.hash)?;
    let report = fx.restore_all(&fx.out("mixed-gaps")).await?;
    assert_eq!(report.files_with_accepted_loss, 0, "{report:?}");
    assert!(
        report
            .failed
            .iter()
            .any(|(_, reason)| reason.contains("chunk 1"))
    );

    accept(&crate::utils::chunk::ChunkHash::of(second, &fx.naming_key))?;
    let report = fx.restore_all(&fx.out("accepted-gaps")).await?;
    assert_eq!(report.files_with_accepted_loss, 1, "{report:?}");
    assert!(
        report
            .failed
            .iter()
            .any(|(_, reason)| reason.contains("chunk 0 with accepted loss"))
    );
    db.execute("UPDATE Destinations SET kind = 'detached'", [])?;
    let report = fx.restore_all(&fx.out("no-source-accepted")).await?;
    assert_eq!(report.files_with_accepted_loss, 1, "{report:?}");
    db.execute(
        "DELETE FROM LostChunks WHERE chunk_id = (SELECT chunk_id FROM Chunks WHERE hash = ?1)",
        [crate::utils::chunk::ChunkHash::of(second, &fx.naming_key).as_bytes()],
    )?;
    let report = fx.restore_all(&fx.out("no-source-unaccepted")).await?;
    assert_eq!(
        report.failed,
        [(
            fx.src.join("file"),
            format!("{NO_DESTINATION} (accepted loss and newly missing data)"),
        )]
    );
    assert_eq!(report.files_with_accepted_loss, 0, "{report:?}");
    Ok(())
}

#[tokio::test]
async fn restore_without_a_destination_reports_each_paths_loss() -> Result<()> {
    let fx = backup(1)?;
    fx.put("a-accepted", b"accepted")?;
    fx.put("b-missing", b"missing")?;
    fx.run().await?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute(
        "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks WHERE hash = ?1",
        [crate::utils::chunk::ChunkHash::of(b"accepted", &fx.naming_key).as_bytes()],
    )?;
    db.execute("UPDATE Destinations SET kind = 'detached'", [])?;
    let report = fx.restore_all(&fx.out("no-source")).await?;
    assert_eq!(
        report.failed,
        [
            (
                fx.src.join("a-accepted"),
                format!("{NO_DESTINATION} (accepted loss)")
            ),
            (fx.src.join("b-missing"), NO_DESTINATION.to_owned()),
        ]
    );
    assert_eq!(report.files_with_accepted_loss, 1);
    Ok(())
}

#[tokio::test]
async fn intact_chunks_with_the_wrong_content_digest_are_not_published() -> Result<()> {
    let (fx, _) = two_chunks().await?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute(
        "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks",
        [],
    )?;
    assert_eq!(
        db.execute("UPDATE Contents SET hash = zeroblob(32) WHERE form = 2", [])?,
        1
    );
    let out = fx.out("wrong-content");
    let report = fx.restore_all(&out).await?;
    let [(_, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert!(reason.contains("not the content on record"), "{reason}");
    assert_eq!(report.files_with_accepted_loss, 0);
    assert!(!fx.restored(&out, "file").exists());
    Ok(())
}

async fn two_chunks() -> Result<(Fixture, Vec<u8>)> {
    let fx = backup(1)?;
    // Equal lengths keep the manifest's offsets valid when the chunks swap.
    let mut content = Vec::with_capacity(2 * MAX_CHUNK_LEN);
    for byte in uncut_bytes(&fx.naming_key).take(2) {
        content.resize(content.len() + MAX_CHUNK_LEN, byte);
    }
    fx.put("file", &content)?;
    fx.run().await?;
    let manifest = fx.catalog()?.content_manifest(&fx.id(&content))?;
    assert_eq!(manifest.chunks, 2);
    Ok((fx, content))
}

async fn assert_unpublished(fx: &Fixture, reason_contains: &str) -> Result<()> {
    let out = fx.out("out");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.selected, report.restored, report.bytes), (1, 0, 0));
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert_eq!(*path, fx.src.join("file"));
    assert!(reason.contains(reason_contains), "{reason}");
    assert_eq!(fs::read_dir(fx.restored(&out, ""))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_manifest_with_swapped_chunks_is_not_published() -> Result<()> {
    let (fx, _) = two_chunks().await?;
    let conn = Connection::open(fx.cfg.join("t.db"))?;
    let (first, second): (i64, i64) = conn.query_one(
        "SELECT a.chunk_id, b.chunk_id FROM ContentChunks AS a
         JOIN ContentChunks AS b USING (content_id) WHERE a.seq = 0 AND b.seq = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    conn.execute(
        "UPDATE ContentChunks SET chunk_id = CASE seq WHEN 0 THEN ?1 ELSE ?2 END",
        [second, first],
    )?;
    assert_unpublished(&fx, "not the content on record").await
}

#[tokio::test]
async fn a_manifest_missing_its_last_chunk_is_not_published() -> Result<()> {
    let (fx, _) = two_chunks().await?;
    Connection::open(fx.cfg.join("t.db"))?
        .execute("DELETE FROM ContentChunks WHERE seq = 1", [])?;
    assert_unpublished(&fx, "manifest is incomplete").await
}

#[tokio::test]
async fn a_manifest_with_an_extra_chunk_is_not_published() -> Result<()> {
    let (fx, _) = two_chunks().await?;
    assert_eq!(
        Connection::open(fx.cfg.join("t.db"))?.execute(
            "INSERT INTO ContentChunks (content_id, seq, chunk_id, offset)
             SELECT content_id, 2, ContentChunks.chunk_id, Contents.size
             FROM ContentChunks JOIN Contents USING (content_id) WHERE seq = 0",
            [],
        )?,
        1
    );
    assert_unpublished(&fx, "manifest is incomplete").await
}

#[tokio::test]
async fn a_location_with_another_chunks_encoding_is_not_published() -> Result<()> {
    let (fx, content) = two_chunks().await?;
    let first = encoding(&fx, &content, 0)?;
    let second = encoding(&fx, &content, 1)?;
    let conn = Connection::open(fx.cfg.join("t.db"))?;
    // Point the first encoding at the second's bytes, with their real digest.
    conn.execute(
        "DELETE FROM PackEntries WHERE enc_id = ?1",
        [first.cursor.0],
    )?;
    conn.execute(
        "UPDATE PackEntries SET enc_id = ?1 WHERE enc_id = ?2",
        [first.cursor.0, second.cursor.0],
    )?;
    conn.execute(
        "UPDATE Encodings SET enc_len = ?1, enc_hash = ?2 WHERE enc_id = ?3",
        params![
            i64::try_from(second.digest.len)?,
            second.digest.hash,
            first.cursor.0
        ],
    )?;
    assert_unpublished(&fx, "frame authentication failed").await
}

#[tokio::test]
async fn a_recorded_holders_damage_is_reported_when_an_unrecorded_pack_is_absent() -> Result<()> {
    let fx = backup(2)?;
    let content = b"damaged at the recorded holder";
    fx.put("file", content)?;
    fx.run().await?;
    let entry = encoding(&fx, content, 0)?;
    damage_encoding(&pack_path(&fx, 0, &entry)?, &entry)?;
    fs::remove_file(pack_path(&fx, 1, &entry)?)?;
    let ids = fx.destination_ids()?;
    let [_, unrecorded] = ids.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    Connection::open(fx.cfg.join("t.db"))?
        .execute("DELETE FROM PackCopies WHERE dest_id = ?1", [unrecorded])?;
    assert_unpublished(&fx, "encoding hash does not match").await
}

#[tokio::test]
async fn a_two_destination_pack_backup_recovers_and_restores_from_b_alone() -> Result<()> {
    let fx = backup(2)?;
    let byte = uncut_bytes(&fx.naming_key)
        .next()
        .context("missing fixture byte")?;
    let mut large = vec![byte; MAX_CHUNK_LEN];
    large.extend(b"the last chunk");
    fx.put("large", &large)?;
    fx.put("sub/small", b"some bytes")?;
    fx.put("empty", b"")?;
    fx.run().await?;
    let expected = tree(&fx.src)?;
    let [a, b] = fx.dests.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    fs::remove_dir_all(a)?;
    fs::remove_dir_all(&fx.src)?;
    fs::remove_dir_all(&fx.cfg)?;

    let cfg = fx.out("recovered");
    crate::engine::create::make_config_dir(&cfg)?;
    let recovered = Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(b),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.rebound.held, Some(1));
    let fx = Fixture { cfg, ..fx };
    let out = fx.out("out");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.unrecorded, 0);
    assert_eq!(tree(&fx.restored(&out, ""))?, expected);
    Ok(())
}

/// Store exactly these encodings in one pack so the restore order is predictable.
pub(in crate::engine::restore) async fn pack_chunks(
    fx: &Fixture,
    chunks: &[&[u8]],
) -> Result<crate::db::sqlite::PackProposal> {
    pack_chunks_at(fx, 0, chunks).await
}

async fn pack_chunks_at(
    fx: &Fixture,
    index: usize,
    chunks: &[&[u8]],
) -> Result<crate::db::sqlite::PackProposal> {
    let catalog = fx.catalog()?;
    let scratch = Scratch::new(&fx.cfg);
    let (pack, proposal) = seal_pack(&catalog, &scratch, chunks)?;
    let dests = fx.destination_ids()?;
    let id = *dests.get(index).context("missing destination id")?;
    let dest = fx.dests.get(index).context("missing destination path")?;
    let intents = catalog.propose_pack(&proposal, &[id])?;
    let [intent] = intents.as_slice() else {
        return Err(anyhow!("expected one intent"));
    };
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    Ok(proposal)
}

pub(in crate::engine::restore) fn put_manifest(
    fx: &Fixture,
    path: &str,
    chunks: &[&[u8]],
) -> Result<Vec<u8>> {
    use crate::{db::sqlite::ManifestChunk, utils::chunk::ChunkHash};

    let bytes = chunks.concat();
    let id = manifest_id(fx, &bytes, chunks.len());
    let mut offset = 0;
    let manifest = chunks.iter().enumerate().map(|(seq, chunk)| {
        let size = chunk.len() as u64;
        let part = ManifestChunk {
            seq: seq as u64,
            offset,
            size,
            hash: ChunkHash::of(chunk, &fx.naming_key),
        };
        offset += size;
        Ok(part)
    });
    fx.catalog()?
        .record_content(&id, bytes.len() as u64, manifest)?;
    fx.put(path, &bytes)?;
    fx.pack_manifests
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(fx.src.join(path), id);
    Ok(bytes)
}

fn manifest_id(fx: &Fixture, bytes: &[u8], chunks: usize) -> ContentId {
    match chunks {
        0 => ContentId::Empty,
        1 => ContentId::One(crate::utils::chunk::ChunkHash::of(bytes, &fx.naming_key)),
        _ => {
            let mut hash = fx.naming_key.content_hasher();
            hash.update(bytes);
            ContentId::from_bytes(*hash.finalize().as_bytes())
        }
    }
}

/// Record the fixture version directly so restore sees the intended pack
/// layout, including cuts chosen to control the order of reads.
pub(in crate::engine::restore) fn record_pack_layout(fx: &Fixture) -> Result<()> {
    use crate::{
        db::sqlite::{ScanRecord, ScannedFile},
        utils::stat::Observed,
    };

    let manifests = fx
        .pack_manifests
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let files = manifests
        .iter()
        .map(|(path, hash)| {
            Ok(ScannedFile {
                observed: Observed::of(&fs::metadata(path)?),
                ..ScannedFile::of(path.clone(), *hash)
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let catalog = fx.catalog()?;
    catalog.record_scan(
        &ScanRecord {
            version: catalog.create_version()?,
            scanned_files: &files,
            others: &[],
            unread: &[],
            mounts: &[],
            let_go: &[],
            read_again: &[],
            admitted: Some(&fx.destination_ids()?),
        },
        None,
    )
}

type Reads = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// Move the fixture's pack reads to S3 and record each GET and its Range header.
fn watch_reads(fx: &Fixture, packs: &[&crate::db::sqlite::PackProposal]) -> Result<Reads> {
    watch_reads_at(fx, 0, packs)
}

fn watch_reads_at(
    fx: &Fixture,
    index: usize,
    packs: &[&crate::db::sqlite::PackProposal],
) -> Result<Reads> {
    let dest = fx.dests.get(index).context("missing destination path")?;
    let ids = fx.destination_ids()?;
    let id = ids.get(index).context("missing destination id")?;
    let (mock, _) = mock::shared();
    let prefix = format!("restore-plan-{:032x}", rand::random::<u128>());
    let catalog = fx.catalog()?;
    let root = Root::new(Some(&prefix), &Namespace::format1(&catalog.backup_id()?));
    for pack in packs {
        let path = crate::engine::testing::pack_path(dest, pack.hash)?;
        let key = root.name(&ObjectKey::Pack(pack.hash, pack.len));
        mock.state().objects.insert(key, fs::read(path)?);
    }
    let reads = Reads::default();
    let hook = reads.clone();
    // A replan also reads the marker and heads; only pack reads count here.
    mock.add_hook(move |request, _| {
        if request.method == "GET"
            && request.key.starts_with(root.as_str())
            && request.key.contains("/packs/")
            && let Some((_, hash)) = request.key.rsplit_once('/')
        {
            hook.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((hash.to_string(), request.headers.get("range").cloned()));
        }
        None
    });
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "UPDATE Destinations SET kind = 's3', target = ?1 WHERE dest_id = ?2",
        params![format!("s3://mock/bucket/{prefix}"), id],
    )?;
    Ok(reads)
}

#[tokio::test]
async fn a_short_outage_at_the_only_source_preserves_stdout_and_large_attributes() -> Result<()> {
    use crate::storage::s3::RANGE_UNREACHABLE;
    use mock::{RETRY_TIME, RetryTime};

    let fx = backup(1)?;
    let body = b"body after a short outage";
    let value = vec![0x46; 65_537];
    let body_pack = pack_chunks(&fx, &[body]).await?;
    let attr_pack = pack_chunks(&fx, &[&value]).await?;
    fx.put("file", body)?;
    capture_indirect_attribute(&fx, "file", &value).await?;
    let reads = watch_reads(&fx, &[&body_pack, &attr_pack])?;

    let path = fx.src.join("file");
    let selection = select(&fx.cfg, "t", Some(path.as_os_str()), None)?.context("Missing file")?;
    let mut denied = [body_pack.hash, attr_pack.hash].into_iter().map(|pack| {
        let time = RetryTime::new();
        let clock = time.clone();
        let unreachable: Box<dyn Fn(&ObjectKey) -> bool + Send + Sync> = Box::new(move |key| {
            matches!(key, ObjectKey::Pack(hash, _) if *hash == pack) && clock.elapsed().is_zero()
        });
        (time, unreachable)
    });
    let (time, unreachable) = denied.next().context("body outage")?;
    let bytes = RETRY_TIME
        .scope(
            time.clone(),
            RANGE_UNREACHABLE.scope(
                unreachable,
                restore_to_writer(&selection, Some(fx.words()?), None, Vec::new()),
            ),
        )
        .await?;
    assert_eq!(bytes, body);
    assert!(!time.elapsed().is_zero());

    let (time, unreachable) = denied.next().context("attribute outage")?;
    let out = fx.out("attribute-after-outage");
    let report = RETRY_TIME
        .scope(
            time.clone(),
            RANGE_UNREACHABLE.scope(unreachable, fx.restore(&out, None, None, true)),
        )
        .await?;
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "file"))?, body);
    // Some filesystems cannot apply an individual attribute this large.
    assert!(
        report
            .unread_attribute_values
            .iter()
            .all(|(_, _, _, failure)| { *failure == AttributeFailure::Unapplied }),
        "{report:?}"
    );
    assert!(!time.elapsed().is_zero());
    assert!(
        reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(hash, _)| { *hash == attr_pack.hash.to_string() })
    );
    Ok(())
}

#[tokio::test]
async fn a_source_that_stays_down_spends_its_retry_round_once() -> Result<()> {
    use crate::storage::s3::RANGE_UNREACHABLE;
    use mock::{RETRY_TIME, RetryTime};

    let fx = backup(1)?;
    let value = vec![0x46; 65_537];
    let attr = pack_chunks(&fx, &[&value]).await?;
    let dir = fx.src.join("dir");
    fs::create_dir(&dir)?;
    capture_indirect_attribute(&fx, "dir", &value).await?;
    watch_reads(&fx, &[&attr])?;

    let time = RetryTime::new();
    let before_settle = Arc::new(std::sync::Mutex::new(None));
    let clock = time.clone();
    let paused = before_settle.clone();
    let hash = attr.hash;
    let out = fx.out("attribute-still-unreachable");
    let report = RETRY_TIME
        .scope(
            time.clone(),
            RANGE_UNREACHABLE.scope(
                Box::new(move |key| matches!(key, ObjectKey::Pack(pack, _) if *pack == hash)),
                BEFORE_SETTLE.scope(
                    Box::new(move || {
                        *paused.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(clock.elapsed());
                        Ok(())
                    }),
                    fx.restore_all(&out),
                ),
            ),
        )
        .await?;
    assert!(
        matches!(report.unread_attribute_values.as_slice(), [(path, 1, _, AttributeFailure::Missing)]
        if path == &dir),
        "{report:?}"
    );
    assert!(!time.elapsed().is_zero());
    assert_eq!(
        *before_settle.lock().unwrap_or_else(PoisonError::into_inner),
        Some(time.elapsed())
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_overlap_avoids_whole_get_for_tail() -> Result<()> {
    overlapping_packs_restore_only_the_tail(false, false).await?;
    overlapping_packs_restore_only_the_tail(false, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_gap_only_requests_tail() -> Result<()> {
    overlapping_packs_restore_only_the_tail(true, false).await
}

async fn overlapping_packs_restore_only_the_tail(gap: bool, deny_whole: bool) -> Result<()> {
    let fx = backup(3)?;
    let mut shared = vec![0; 1024 * 1024];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut shared);
    // Pack IDs start with disk B, but restore reads disk A first.
    pack_chunks_at(&fx, 1, &[&shared]).await?;
    pack_chunks_at(&fx, 0, &[b"another"]).await?;
    let tail = b"tail";
    let remote = if gap {
        let mut unselected = vec![0; 1024 * 1024];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut unselected);
        pack_chunks_at(
            &fx,
            2,
            &[&shared, &unselected, b"unselected extra bytes", tail],
        )
        .await?
    } else {
        pack_chunks_at(&fx, 2, &[&shared, tail]).await?
    };
    let files = [
        ("shared", shared.as_slice()),
        ("another", b"another"),
        ("tail", tail),
    ];
    for (name, bytes) in files {
        put_manifest(&fx, name, &[bytes])?;
    }
    record_pack_layout(&fx)?;
    let reads = watch_reads_at(&fx, 2, &[&remote])?;
    let hash = remote.hash.to_string();
    if deny_whole {
        let hash = hash.clone();
        mock::shared().0.add_hook(move |request, _| {
            (request.method == "GET"
                && request.key.ends_with(&hash)
                && !request.headers.contains_key("range"))
            .then(|| mock::Reply::error(403, "AccessDenied").into())
        });
    }
    let out = fx.out("overlapping-packs");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.selected, report.restored), (3, 3), "{report:?}");
    for (name, bytes) in files {
        assert_eq!(fs::read(fx.restored(&out, name))?, bytes);
    }
    let entry = remote.entries.last().context("missing tail encoding")?;
    // Raw, in one sealed frame: only its tag is added.
    assert_eq!(entry.digest.len, (tail.len() + MIN_ENCODING_LEN - 1) as u64);
    let header = blocks_header(entry, remote.len);
    let requests = reads.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(*requests, [(hash, Some(header))]);
    Ok(())
}

#[tokio::test]
async fn shared_packs_are_fetched_once_as_files_complete_out_of_order() -> Result<()> {
    use crate::engine::restore::planned::STAGED_FILE_BUDGET;

    let fx = backup(1)?;
    let tail = b"the last chunk is in the first pack";
    let tail_pack = pack_chunks(&fx, &[tail]).await?;
    let heads: Vec<_> = (0..STAGED_FILE_BUDGET + 3)
        .map(|index| format!("first chunk of file {index}"))
        .collect();
    let chunks: Vec<_> = heads.iter().map(String::as_bytes).collect();
    let head_pack = pack_chunks(&fx, &chunks).await?;
    let quick = b"one pack completes this file";
    let quick_pack = pack_chunks(&fx, &[quick]).await?;
    put_manifest(&fx, "quick", &[quick])?;
    for (index, head) in heads.iter().enumerate() {
        put_manifest(&fx, &format!("dir-{index}/file"), &[head.as_bytes(), tail])?;
    }
    record_pack_layout(&fx)?;
    let reads = watch_reads(&fx, &[&tail_pack, &head_pack, &quick_pack])?;

    let out = fx.out("out-of-order");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.restored, heads.len() + 1);
    assert_eq!(fs::read(fx.restored(&out, "quick"))?, quick);
    assert_eq!(
        *reads.lock().unwrap_or_else(PoisonError::into_inner),
        [
            (quick_pack.hash.to_string(), None),
            (tail_pack.hash.to_string(), None),
            (head_pack.hash.to_string(), None)
        ]
    );
    for (index, head) in heads.iter().enumerate() {
        let path = fx.restored(&out, &format!("dir-{index}/file"));
        assert_eq!(fs::read(&path)?, [head.as_bytes(), tail].concat());
        assert_eq!(
            fs::read_dir(path.parent().ok_or_else(|| anyhow!("missing directory"))?)?.count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_partial_pack_merges_close_ranges_and_keeps_distant_ranges_separate() -> Result<()> {
    use rand::Rng;

    let fx = backup(1)?;
    // One block lies between those of a and b, three between b and c.
    let mut gap = vec![0; 600 * 1024];
    let mut distant = vec![0; 1024 * 1024];
    rand::rng().fill_bytes(&mut gap);
    rand::rng().fill_bytes(&mut distant);
    let (a, b, c) = (b"alpha", b"bravo", b"charlie");
    let pack = pack_chunks(&fx, &[a, &gap, b, &distant, c]).await?;
    fx.put("a", a)?;
    fx.put("b", b)?;
    fx.put("c", c)?;
    fx.run().await?;
    let reads = watch_reads(&fx, &[&pack])?;

    let out = fx.out("ranges");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    let last = pack.entries.last().context("unexpected pack layout")?;
    assert_eq!(
        *reads.lock().unwrap_or_else(PoisonError::into_inner),
        [
            (pack.hash.to_string(), Some("bytes=0-786431".to_string())),
            (pack.hash.to_string(), Some(blocks_header(last, pack.len))),
        ]
    );
    assert!(blocks_header(last, pack.len).starts_with("bytes=1572864-"));
    assert_eq!(fs::read(fx.restored(&out, "c"))?, b"charlie");
    Ok(())
}

#[tokio::test]
async fn zero_chunks_restore_as_internal_and_trailing_holes() -> Result<()> {
    use rustix::fs::{SeekFrom, seek};

    // A hole starts partway through a copy buffer, on a filesystem block boundary.
    const BLOCK: usize = 96 * 1024;
    let fx = backup(1)?;
    let a = vec![b'a'; BLOCK];
    let b = vec![b'b'; BLOCK];
    let zero = vec![0; BLOCK];
    pack_chunks(&fx, &[&a, &b, &zero]).await?;
    let expected = put_manifest(&fx, "sparse", &[&a, &zero, &b, &zero])?;
    put_manifest(&fx, "twin", &[&a, &zero, &b, &zero])?;
    record_pack_layout(&fx)?;

    let out = fx.out("sparse");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");

    // Some filesystems report only the implicit hole at EOF, and some (APFS)
    // report the holes of a file written this way differently. Write a probe
    // on the same filesystem in the same pattern as the restore, sized first,
    // data at 0 and after the first hole, and synced, and check the holes only
    // where the probe shows them.
    let probe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(fx.out("hole-probe"))?;
    probe.set_len(expected.len() as u64)?;
    probe.write_all_at(&a, 0)?;
    probe.write_all_at(&b, (2 * BLOCK) as u64)?;
    probe.sync_all()?;
    let reports_holes = seek(&probe, SeekFrom::Hole(0)).is_ok_and(|offset| offset == BLOCK as u64)
        && seek(&probe, SeekFrom::Hole((2 * BLOCK) as u64))
            .is_ok_and(|offset| offset == (3 * BLOCK) as u64);
    // UFS on FreeBSD keeps the last block of a file, a hole or not: past the
    // last data there is what the probe has there, and elsewhere nothing.
    let at_the_end = seek(&probe, SeekFrom::Data((3 * BLOCK) as u64));
    if cfg!(not(target_os = "freebsd")) && reports_holes {
        assert_eq!(at_the_end, Err(rustix::io::Errno::NXIO));
    }
    for name in ["sparse", "twin"] {
        let path = fx.restored(&out, name);
        let file = File::open(&path)?;
        assert_eq!(file.metadata()?.len(), expected.len() as u64);
        assert_eq!(fs::read(path)?, expected);
        if reports_holes {
            assert_eq!(seek(&file, SeekFrom::Hole(0))?, BLOCK as u64);
            assert_eq!(
                seek(&file, SeekFrom::Data(BLOCK as u64))?,
                (2 * BLOCK) as u64
            );
            assert_eq!(
                seek(&file, SeekFrom::Hole((2 * BLOCK) as u64))?,
                (3 * BLOCK) as u64
            );
            assert_eq!(seek(&file, SeekFrom::Data((3 * BLOCK) as u64)), at_the_end);
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_damaged_whole_fetch_still_restores_files_with_intact_encodings() -> Result<()> {
    let fx = backup(1)?;
    let (bad, good) = (b"damaged bytes".as_slice(), b"intact bytes".as_slice());
    let pack = pack_chunks(&fx, &[bad, good]).await?;
    fx.put("bad", bad)?;
    fx.put("good", good)?;
    fx.run().await?;
    fx.damage(0, bad, 0)?;
    let reads = watch_reads(&fx, &[&pack])?;

    let out = fx.out("damaged");
    let report = fx.restore_all(&out).await?;
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert_eq!(path, &fx.src.join("bad"));
    assert!(reason.contains("encoding hash does not match"), "{reason}");
    let damaged = pack.entries.first().context("missing encoding")?;
    assert_eq!(
        *reads.lock().unwrap_or_else(PoisonError::into_inner),
        [
            (pack.hash.to_string(), None),
            (
                pack.hash.to_string(),
                Some(blocks_header(damaged, pack.len))
            ),
        ]
    );
    assert!(!fx.restored(&out, "bad").exists());
    assert_eq!(fs::read(fx.restored(&out, "good"))?, good);
    Ok(())
}

#[tokio::test]
async fn truncated_bulk_reads_salvage_intact_encodings_on_disk() -> Result<()> {
    for merged in [false, true] {
        let fx = backup(1)?;
        let (a, b) = (b"first intact".as_slice(), b"second truncated".as_slice());
        let mut unused = vec![0; 4096];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut unused);
        let pack = if merged {
            pack_chunks(&fx, &[a, b, &unused]).await?
        } else {
            pack_chunks(&fx, &[a, b]).await?
        };
        fx.put("a", a)?;
        fx.put("b", b)?;
        fx.run().await?;
        let entry = encoding(&fx, b, 0)?;
        assert_eq!(entry.pack, pack.hash);
        fs::OpenOptions::new()
            .write(true)
            .open(pack_path(&fx, 0, &entry)?)?
            .set_len(entry.offset + entry.digest.len - 1)?;
        assert_only_a_restored(&fx, a).await?;
    }
    Ok(())
}

async fn assert_only_a_restored(fx: &Fixture, a: &[u8]) -> Result<()> {
    let out = fx.out("salvaged");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.selected, report.restored), (2, 1), "{report:?}");
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(
        report.failed.first().map(|(p, _)| p),
        Some(&fx.src.join("b"))
    );
    assert_eq!(fs::read(fx.restored(&out, "a"))?, a);
    assert!(!fx.restored(&out, "b").exists());
    Ok(())
}

#[tokio::test]
async fn corrupt_s3_bulk_bytes_are_read_again_by_their_blocks() -> Result<()> {
    for merged in [false, true] {
        let fx = backup(1)?;
        let (a, b) = (
            b"unchanged file".as_slice(),
            b"first content of the changed file".as_slice(),
        );
        let unused: Vec<u8> = (0..4096).map(|_| rand::random()).collect();
        let pack = if merged {
            pack_chunks(&fx, &[a, b, &unused]).await?
        } else {
            pack_chunks(&fx, &[a, b]).await?
        };
        fx.put("a", a)?;
        fx.put("b", b)?;
        fx.run().await?;
        let replacement = b"new content of the changed file";
        let latest_pack = pack_chunks(&fx, &[replacement]).await?;
        fx.put("b", replacement)?;
        fx.run().await?;

        let [_, damaged, ..] = pack.entries.as_slice() else {
            return Err(anyhow!("expected two encodings"));
        };
        // The small pack is one block, so both reads ask for the same bytes.
        let retry_range = blocks_header(damaged, pack.len);
        let bulk_range = merged.then(|| retry_range.clone());
        let flip = usize::try_from(damaged.offset)?;
        let hash = pack.hash.to_string();
        let expected_bulk = bulk_range.clone();
        let flipped = std::sync::atomic::AtomicBool::new(false);
        mock::shared().0.add_hook(move |request, state| {
            if request.method != "GET"
                || !request.key.ends_with(&hash)
                || request.headers.get("range") != expected_bulk.as_ref()
                || flipped.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                return None;
            }
            let mut reply = state.answer(request);
            reply.headers.retain(|(name, _)| name == "Content-Range");
            *reply.body.get_mut(flip)? ^= 1;
            Some(reply.into())
        });
        let reads = watch_reads(&fx, &[&pack, &latest_pack])?;

        let out = fx.out("original");
        let report = fx.restore(&out, None, Some(1), false).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, 2);
        assert_eq!(fs::read(fx.restored(&out, "a"))?, a);
        assert_eq!(fs::read(fx.restored(&out, "b"))?, b);
        assert_eq!(
            *reads.lock().unwrap_or_else(PoisonError::into_inner),
            [
                (pack.hash.to_string(), bulk_range),
                (pack.hash.to_string(), Some(retry_range)),
            ]
        );

        let out = fx.out("latest");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, 2);
        assert_eq!(fs::read(fx.restored(&out, "a"))?, a);
        assert_eq!(fs::read(fx.restored(&out, "b"))?, replacement);
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_retry_keeps_a_completed_s3_prefetch() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::{sync::oneshot, time::timeout};

    let fx = backup(1)?;
    let (a, b, c) = (b"alpha", b"bravo", b"charlie");
    let gap: Vec<u8> = (0..1024 * 1024).map(|_| rand::random()).collect();
    let pack = pack_chunks(&fx, &[a, b, &gap, c]).await?;
    fx.put("a", b"previous alpha")?;
    fx.put("b", b)?;
    fx.put("c", c)?;
    fx.run().await?;
    fx.put("a", a)?;
    fx.run().await?;
    let damaged = encoding(&fx, a, 0)?;
    let path = pack_path(&fx, 0, &damaged)?;
    damage_encoding(&path, &damaged)?;
    let distant = pack.entries.last().context("unexpected pack layout")?;
    // The first two encodings share a block, which is read again for the first.
    let ranges = [0..262_144, blocks(distant, pack.len), 0..262_144];
    let (listener, source) = loopback_source(&fx).await?;
    let sources = [source];
    let out = fx.out("refused-retry");
    let context = read_context(&fx, &out, &sources)?;
    let selection = select(&fx.cfg, "t", None, Some(2))?.ok_or_else(|| anyhow!("no version"))?;
    let (finished, prefetched) = oneshot::channel();
    let server = serve_ranges_until_retry_refused(listener, fs::read(path)?, ranges, prefetched);
    let finished = std::sync::Mutex::new(Some(finished));
    let fetched = AtomicUsize::new(0);
    let attempts = Arc::new(AtomicUsize::new(0));
    let observed = attempts.clone();
    let mut report = RestoreReport::default();
    let restore = WATCH.scope(
        Arc::new(move |event, _| match event {
            Event::Attempt(_) => {
                observed.fetch_add(1, Ordering::Relaxed);
            }
            Event::Fetched if fetched.fetch_add(1, Ordering::Relaxed) == 1 => {
                if let Some(finished) = finished
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    let _ = finished.send(());
                }
            }
            _ => {}
        }),
        restore_with_scratch(
            &context,
            selection.files,
            crate::engine::scratch::scratch(&fx.cfg)?,
            &mut report,
        ),
    );
    Box::pin(timeout(Duration::from_secs(10), async {
        tokio::try_join!(server, restore)
    }))
    .await??;
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    assert_eq!(report.restored, 2, "{report:?}");
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert_eq!(path, &fx.src.join("a"));
    assert!(reason.contains("the connection failed"), "{reason}");
    assert!(!fx.restored(&out, "a").exists());
    assert_eq!(fs::read(fx.restored(&out, "b"))?, b);
    assert_eq!(fs::read(fx.restored(&out, "c"))?, c);
    Ok(())
}

async fn loopback_source(fx: &Fixture) -> Result<(tokio::net::TcpListener, Source)> {
    use crate::storage::s3::{S3Store, target::S3Target};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let config = fx.cfg.join("s3.yml");
    fs::write(
        &config,
        format!(
            "hosts:\n  loopback:\n    endpoint: http://{}\n    region: us-east-1\n    access_key: AKIA\n    secret_key: secret\n",
            listener.local_addr()?,
        ),
    )?;
    let target = S3Target::parse("s3://loopback/bucket")?;
    let ids = fx.destination_ids()?;
    let [id] = ids.as_slice() else {
        return Err(anyhow!("expected one recorded destination"));
    };
    let store = S3Store::open(
        &target,
        &Namespace::format1(&fx.catalog()?.backup_id()?),
        &config,
    )?;
    let source = Source {
        id: *id,
        name: target.to_string(),
        store: Store::S3(store),
    };
    Ok((listener, source))
}

async fn serve_ranges_until_retry_refused(
    listener: tokio::net::TcpListener,
    bytes: Vec<u8>,
    [bulk, distant, retry]: [std::ops::Range<u64>; 3],
    prefetched: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let (mut stream, range) = accept_range(&listener).await?;
    assert_eq!(range, range_header(&bulk));
    send_range(&mut stream, &bytes, bulk).await?;
    let (first, range) = accept_range(&listener).await?;
    let (second, other_range) = accept_range(&listener).await?;
    let (mut prefetch, mut exact, exact_range) = if range == range_header(&distant) {
        (first, second, other_range)
    } else {
        assert_eq!(other_range, range_header(&distant));
        (second, first, range)
    };
    assert_eq!(exact_range, range_header(&retry));
    send_range(&mut prefetch, &bytes, distant).await?;
    // Let the prefetch task finish before the exact read reconnects.
    prefetched.await?;
    drop(listener);
    exact
        .write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await?;
    exact.shutdown().await?;
    Ok(())
}

fn range_header(range: &std::ops::Range<u64>) -> String {
    format!("bytes={}-{}", range.start, range.end - 1)
}

/// The 256 KiB blocks around an encoding of a pack of `len` bytes.
fn blocks(entry: &PackEntry, len: u64) -> std::ops::Range<u64> {
    const BLOCK: u64 = 256 * 1024;
    let end = entry.offset + entry.digest.len;
    entry.offset / BLOCK * BLOCK..end.next_multiple_of(BLOCK).min(len)
}

fn blocks_header(entry: &PackEntry, len: u64) -> String {
    range_header(&blocks(entry, len))
}

async fn accept_range(
    listener: &tokio::net::TcpListener,
) -> Result<(tokio::net::TcpStream, String)> {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let (stream, _) = listener.accept().await?;
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    let mut range = None;
    loop {
        line.clear();
        anyhow::ensure!(stream.read_line(&mut line).await? > 0, "incomplete GET");
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("range")
        {
            range = Some(value.trim().to_string());
        }
    }
    Ok((
        stream.into_inner(),
        range.ok_or_else(|| anyhow!("GET has no range"))?,
    ))
}

async fn send_range(
    stream: &mut tokio::net::TcpStream,
    bytes: &[u8],
    range: std::ops::Range<u64>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let body = bytes
        .get(usize::try_from(range.start)?..usize::try_from(range.end)?)
        .ok_or_else(|| anyhow!("GET range is outside the pack"))?;
    stream
        .write_all(
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                range.start,
                range.end - 1,
                bytes.len(),
                body.len(),
            )
            .as_bytes(),
        )
        .await?;
    stream.write_all(body).await?;
    stream.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn interrupted_s3_bulk_bodies_are_retried_by_extent() -> Result<()> {
    use crate::storage::s3::mock::{Answer, Reply};

    for merged in [false, true] {
        let fx = backup(1)?;
        // The first file lies in the first block, the second also in the next.
        let mut bytes = vec![0; 1424 * 1024];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
        let (a, rest) = bytes.split_at(100 * 1024);
        let (b, unused) = rest.split_at(250 * 1024);
        let pack = if merged {
            pack_chunks(&fx, &[a, b, unused]).await?
        } else {
            pack_chunks(&fx, &[a, b]).await?
        };
        fx.put("a", a)?;
        fx.put("b", b)?;
        fx.run().await?;
        let [_, entry, ..] = pack.entries.as_slice() else {
            return Err(anyhow!("expected two encodings"));
        };
        let reads = watch_reads(&fx, &[&pack])?;
        let cut = usize::try_from(entry.offset + entry.digest.len - 1)?;
        // The merged read asks for the same blocks as the second file alone.
        let b_blocks = blocks(entry, pack.len);
        let b_header = range_header(&b_blocks);
        let hash = pack.hash.to_string();
        let was_cut = std::sync::atomic::AtomicBool::new(!merged);
        let (mock, _) = mock::shared();
        mock.add_hook(move |request, state| {
            if request.method != "GET" || !request.key.ends_with(&hash) {
                return None;
            }
            let range = request.headers.get("range");
            let bytes = state.objects.get(&request.key)?;
            let head = if range.is_none() {
                Reply::new(200)
                    .header("ETag", "\"restore\"")
                    .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
                    .body(bytes.clone())
            } else if range != Some(&b_header) {
                return None;
            } else if was_cut.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return Some(Reply::error(416, "InvalidRange").into());
            } else {
                Reply::new(206)
                    .header(
                        "Content-Range",
                        format!("bytes 0-{}/{}", b_blocks.end - 1, bytes.len()),
                    )
                    .body(bytes.get(..usize::try_from(b_blocks.end).ok()?)?)
            };
            Some(Answer::Cut(head, cut))
        });

        assert_only_a_restored(&fx, a).await?;
        let a_header = "bytes=0-262143".to_string();
        let requests = reads.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(
            requests
                .iter()
                .any(|(_, range)| range.as_ref() == Some(&a_header)),
            "{requests:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_503_leaves_the_s3_source_available_for_later_packs() -> Result<()> {
    let fx = backup(1)?;
    let a = b"in the first pack";
    let b = b"in another pack";
    let first = pack_chunks(&fx, &[a]).await?;
    let second = pack_chunks(&fx, &[b]).await?;
    fx.put("a", a)?;
    fx.put("b", b)?;
    fx.run().await?;
    let reads = watch_reads(&fx, &[&first, &second])?;
    let key = first.hash.to_string();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = attempts.clone();
    mock::shared().0.add_hook(move |request, _| {
        (request.method == "GET" && request.key.ends_with(&key)).then(|| {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            mock::Reply::error(503, "ServiceUnavailable").into()
        })
    });
    let out = fx.out("one-pack-unavailable");
    let report = fx.restore_all(&out).await?;
    assert_eq!((report.restored, report.failed.len()), (1, 1), "{report:?}");
    let [(path, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("expected one failed file"));
    };
    assert_eq!(path, &fx.src.join("a"));
    assert!(
        reason.contains("s3://mock/bucket/") && reason.contains("503"),
        "{reason}"
    );
    assert_eq!(fs::read(fx.restored(&out, "b"))?, b);
    assert!(attempts.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let requests = reads.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(*requests, [(second.hash.to_string(), None)]);

    Ok(())
}

pub(in crate::engine::restore) fn read_context<'a>(
    fx: &'a Fixture,
    out: &'a Path,
    sources: &'a [Source],
) -> Result<Context<'a>> {
    let catalog = fx.catalog()?;
    let unlocked = Box::leak(Box::new(crate::engine::recipients::unlock(
        &catalog,
        fx.words()?,
        "t",
    )?));
    let reader = super::super::reader_of(unlocked);
    Ok(Context {
        metadata_catalog: catalog.clone(),
        metadata_keys: crate::engine::restore::packs::PackKeys::new(reader.recipient),
        advance: tokio::sync::Mutex::default(),
        reader_generation: catalog.restore_generation()?,
        source_destinations: catalog.destinations()?,
        catalog: std::sync::Mutex::new(catalog),
        directory_attributes: std::collections::HashMap::new(),
        attribute_hashes: std::collections::HashMap::new(),
        notices: crate::engine::restore::metadata::Notices::default(),
        source_health: SourceHealth::default(),
        directory_scratch: stream::SharedAttributeScratch::default(),
        reader,
        temp_dir: crate::engine::ownership::reader_base(&fx.cfg.join("t.db"), None)?,
        naming_key: fx.naming_key.clone(),
        sources,
        fixed_publication: false,
        keys: crate::engine::restore::packs::PackKeys::new(reader.recipient),
        output: Output::open(out, output::OutputOptions::default())?,
        root: out,
        kept_out: &[],
        owner: false,
        progress: None,
    })
}

#[tokio::test]
async fn a_refused_counted_source_is_tried_once_per_pack_before_off_record_reads() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    use crate::storage::s3::{S3Store, target::S3Target};
    use rand::RngExt;

    let fx = backup(1)?;
    // A bound socket that never listens reliably refuses connections.
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind("127.0.0.1:0".parse()?)?;
    let config = fx.cfg.join("s3.yml");
    fs::write(
        &config,
        format!(
            "hosts:\n  refused:\n    endpoint: http://{}\n    region: us-east-1\n    access_key: AKIA\n    secret_key: secret\n",
            socket.local_addr()?,
        ),
    )?;

    let filler: Vec<u8> = rand::rng().random_iter().take(1024 * 1024).collect();
    let a = pack_chunks(&fx, &[b"a head", &filler, b"a tail"]).await?;
    let b = pack_chunks(&fx, &[b"b head", &filler, b"b tail"]).await?;
    let c = pack_chunks(&fx, &[b"healthy"]).await?;
    put_manifest(&fx, "a", &[b"a head", b"a tail"])?;
    put_manifest(&fx, "b", &[b"b head", b"b tail"])?;
    put_manifest(&fx, "c", &[b"healthy"])?;
    record_pack_layout(&fx)?;
    let [dest] = fx.dests.as_slice() else {
        return Err(anyhow!("expected a single destination"));
    };
    for pack in [&a, &b] {
        fs::remove_file(crate::engine::testing::pack_path(dest, pack.hash)?)?;
    }
    let destinations = fx.destination_ids()?;
    let [recorded] = destinations.as_slice() else {
        return Err(anyhow!("expected one recorded destination"));
    };
    let primary = *recorded;
    let local = -1;
    let target = S3Target::parse("s3://refused/bucket")?;
    let sources = [
        Source {
            id: primary,
            name: target.to_string(),
            store: Store::S3(S3Store::open(
                &target,
                &Namespace::format1(&fx.catalog()?.backup_id()?),
                &config,
            )?),
        },
        Source {
            id: local,
            name: "local copy".to_string(),
            store: Store::Local(LocalStore::new(namespace_dir(dest)?)),
        },
    ];
    let out = fx.out("refused-source");
    let context = read_context(&fx, &out, &sources)?;
    let selection = select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no version"))?;
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = attempts.clone();
    let mut report = RestoreReport::default();
    WATCH
        .scope(
            Arc::new(move |event, hash| {
                if let Event::Attempt(id) = event {
                    observed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((hash, id));
                }
            }),
            restore_with_scratch(
                &context,
                selection.files,
                crate::engine::scratch::scratch(&fx.cfg)?,
                &mut report,
            ),
        )
        .await?;
    drop(socket);

    assert_eq!((report.restored, report.failed.len()), (1, 2), "{report:?}");
    let attempts = attempts.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(attempts.iter().take(3).all(|&(_, id)| id == primary));
    for (hash, expected) in [
        (a.hash, vec![primary, local, local]),
        (b.hash, vec![primary, local, local]),
        (c.hash, vec![primary, local]),
    ] {
        let actual: Vec<_> = attempts
            .iter()
            .filter_map(|&(pack, id)| (pack == hash).then_some(id))
            .collect();
        assert_eq!(actual, expected, "{attempts:?}");
    }
    let Some((_, reason)) = report.failed.iter().find(|(path, _)| path.ends_with("b")) else {
        return Err(anyhow!("missing failed file b"));
    };
    assert!(
        reason.contains("s3://refused/bucket") && reason.contains("the connection failed"),
        "{reason}"
    );
    assert_eq!(fs::read(fx.restored(&out, "c"))?, b"healthy");
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn lost_parked_seed_replay(retiring: bool, off_record: bool) -> Result<()> {
    use crate::engine::restore::{
        packs::{Event, WATCH},
        planned::STAGED_FILE_BUDGET,
    };
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    let fx = backup(1)?;
    let head = b"a shared first chunk";
    let tails: Vec<_> = (0..STAGED_FILE_BUDGET + 3)
        .map(|index| format!("tail {index}"))
        .collect();
    let mut tails: Vec<_> = tails.iter().map(String::as_bytes).collect();
    tails.sort_by_key(|tail| manifest_id(&fx, &[head.as_slice(), tail].concat(), 2));
    let first = pack_chunks(&fx, &[head]).await?;
    let second = pack_chunks(&fx, &tails).await?;
    let (tail, fillers) = tails.split_first().ok_or_else(|| anyhow!("missing tail"))?;
    let expected = put_manifest(&fx, "a-lost/file", &[head, tail])?;
    put_manifest(&fx, "z-twin/file", &[head, tail])?;
    for (index, tail) in fillers.iter().enumerate() {
        put_manifest(&fx, &format!("filler-{index}/file"), &[head, tail])?;
    }
    record_pack_layout(&fx)?;
    if off_record {
        Connection::open(fx.cfg.join("t.db"))?.execute(
            "DELETE FROM PackCopies WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
            [second.hash.as_bytes().as_slice()],
        )?;
    }
    if retiring {
        Connection::open(fx.cfg.join("t.db"))?.execute(
            "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen",
            [],
        )?;
    }

    let out = fx.out("lost-seed");
    let removed = fx.restored(&out, "a-lost");
    // Moved away, not deleted: a deleted directory frees its inode, which
    // the next directory of the restore may take, and the restore rightly
    // refuses a directory it knows under another name.
    let away = fx.out("a-lost-moved-away");
    let did_remove = Arc::new(std::sync::OnceLock::new());
    let done = did_remove.clone();
    let reads = Arc::new(AtomicUsize::new(0));
    let seen = reads.clone();
    let progress = Arc::new(Progress::default());
    let samples = Arc::new(std::sync::Mutex::new(Vec::new()));
    let counts = progress.clone();
    let observed = samples.clone();
    let hook = Arc::new(move |event, hash| {
        if event == Event::Decoding {
            if hash == first.hash {
                seen.fetch_add(1, Relaxed);
            }
            if hash == second.hash {
                done.get_or_init(|| fs::rename(&removed, &away));
            }
        }
        if event == Event::Decoded
            && hash == first.hash
            && let Some(sample) = counts.snapshot()
        {
            observed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(sample.done);
        }
    });
    let selection = select(&fx.cfg, "t", None, None)?.context("missing version")?;
    let options = RestoreOptions {
        into: out.clone(),
        temp_dir: None,
        overwrite: false,
        wider_modes: false,
    };
    let report = WATCH
        .scope(
            hook,
            restore_reporting(selection, fx.words()?, &options, Some(&progress)),
        )
        .await?;
    assert!(matches!(did_remove.get(), Some(Ok(()))));
    assert_eq!(report.restored, tails.len(), "{report:?}");
    let file_failures: Vec<_> = report
        .failed
        .iter()
        .filter(|(path, _)| path.ends_with("file"))
        .collect();
    let [failure] = file_failures.as_slice() else {
        return Err(anyhow!("expected one file failure: {report:?}"));
    };
    assert_eq!(failure.0, fx.src.join("a-lost/file"));
    assert!(
        report
            .failed
            .iter()
            .any(|(path, _)| path == &fx.src.join("a-lost"))
    );
    assert_eq!(fs::read(fx.restored(&out, "z-twin/file"))?, expected);
    assert_eq!(reads.load(Relaxed), 2);
    check_lost_seed_progress(
        &progress,
        &samples.lock().unwrap_or_else(PoisonError::into_inner),
        head.len(),
        &tails,
    )
}

fn check_lost_seed_progress(
    progress: &Progress,
    samples: &[crate::engine::progress::Count],
    head: usize,
    tails: &[&[u8]],
) -> Result<()> {
    use crate::engine::progress::Count;
    let (tail, fillers) = tails.split_first().context("missing tail")?;
    let size = tails
        .iter()
        .map(|tail| (head + tail.len()) as u64)
        .sum::<u64>();
    assert_eq!(
        samples,
        &[
            Count {
                items: 0,
                bytes: (head * tails.len()) as u64
            },
            Count {
                items: fillers.len() as u64,
                // The head written again after the loss is counted again.
                bytes: size - tail.len() as u64 + head as u64
            },
        ],
    );
    let after = progress
        .counting_snapshot()
        .context("missing final restore progress")?;
    assert_eq!(
        (after.items, after.bytes),
        (
            Some((tails.len() + 1) as u64),
            Some(size + (head + tail.len()) as u64)
        )
    );
    assert_eq!(
        after.done,
        Count {
            items: tails.len() as u64,
            bytes: size + head as u64
        }
    );
    Ok(())
}

#[tokio::test]
async fn a_lost_parked_seed_replays_its_chunks_into_an_independent_name() -> Result<()> {
    lost_parked_seed_replay(false, false).await
}

#[tokio::test]
async fn a_lost_seed_replays_a_retiring_only_pack() -> Result<()> {
    lost_parked_seed_replay(true, false).await
}

#[tokio::test]
async fn a_lost_seed_replays_an_off_record_pack() -> Result<()> {
    lost_parked_seed_replay(false, true).await
}

#[tokio::test]
async fn output_failure_alone_makes_no_newer_catalog_request() -> Result<()> {
    use super::super::planned::{LIST_WATCH, OUTPUT_FAILURE_ON_BUILD, STAGE_WATCH};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fx = backup(1)?;
    fx.put("file", b"healthy stored bytes")?;
    fx.run().await?;
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks",
        [],
    )?;
    let listed = Arc::new(AtomicUsize::new(0));
    let staged = Arc::new(std::sync::Mutex::new(Vec::new()));
    let out = fx.out("output-failure-alone");
    let report = OUTPUT_FAILURE_ON_BUILD
        .scope(
            (),
            LIST_WATCH.scope(
                listed.clone(),
                STAGE_WATCH.scope(staged.clone(), fx.restore_all(&out)),
            ),
        )
        .await?;
    assert_eq!(report.restored, 0);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.files_with_accepted_loss, 0);
    assert_eq!(listed.load(Ordering::Relaxed), 0);
    assert_eq!(
        staged.lock().unwrap_or_else(PoisonError::into_inner).len(),
        0
    );
    Ok(())
}

#[tokio::test]
async fn a_newer_catalog_scratch_failure_is_reported_once_per_affected_path() -> Result<()> {
    use crate::engine::{
        recover::FAIL_READER_SCRATCH,
        run::pack_testing::{HOOKS, Hooks},
    };
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};

    let fx = backup(1)?;
    let body = b"missing body";
    let readable = b"readable body";
    let value = vec![0x46; 65_537];
    for bytes in [body.as_slice(), readable.as_slice(), &value] {
        pack_chunks(&fx, &[bytes]).await?;
    }
    fx.put("missing", body)?;
    fx.put("readable", readable)?;
    fx.put("attr-a", b"")?;
    fx.put("attr-b", b"")?;
    let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
    let snapshot = test_snapshot(name, &value);
    HOOKS
        .scope(
            Hooks {
                attribute_capture: Some(Arc::new(move |path| {
                    matches!(
                        path.file_name().and_then(OsStr::to_str),
                        Some("attr-a" | "attr-b")
                    )
                    .then(|| snapshot.clone())
                })),
                ..Hooks::default()
            },
            fx.run(),
        )
        .await?;

    let reader = fx.out("reader-before-scratch-failure");
    crate::engine::create::make_config_dir(&reader)?;
    Recovery::begin(&reader, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("disk")?),
            Some(1),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    fx.put("new", b"publish a newer head")?;
    fx.run().await?;
    fs::remove_file(fx.pack(0, body)?)?;
    fs::remove_file(fx.pack(0, &value)?)?;

    let selection = select(&reader, "t", None, Some(1))?.context("old version")?;
    let out = fx.out("restore-with-scratch-failure");
    let words = fx.words()?;
    let (report, attempts) = FAIL_READER_SCRATCH
        .scope(std::cell::Cell::new(0), async {
            let result = restore(
                selection,
                words,
                &RestoreOptions {
                    into: out.clone(),
                    temp_dir: None,
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await;
            (result, FAIL_READER_SCRATCH.with(std::cell::Cell::get))
        })
        .await;
    let report = report?;
    assert_eq!(attempts, 1);
    assert_eq!(fs::read(fx.restored(&out, "readable"))?, readable);
    assert_eq!(report.failed.len(), 3, "{report:?}");
    for (name, (path, reason)) in ["attr-a", "attr-b", "missing"]
        .into_iter()
        .zip(report.failed)
    {
        assert_eq!(path, fx.src.join(name));
        assert!(
            reason.contains("cannot stage reader catalog in scratch"),
            "{reason}"
        );
        assert!(!fx.restored(&out, name).exists());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetching_overlaps_decoding_on_disk_and_s3() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    use std::{
        sync::{Mutex, mpsc},
        time::Duration,
    };

    for s3 in [false, true] {
        let fx = backup(1)?;
        let first_bytes = random_chunks(&fx, "first")?;
        let second_bytes = random_chunks(&fx, "second")?;
        let first = pack_chunks(&fx, &first_bytes.chunks(1024 * 1024).collect::<Vec<_>>()).await?;
        let second =
            pack_chunks(&fx, &second_bytes.chunks(1024 * 1024).collect::<Vec<_>>()).await?;
        record_pack_layout(&fx)?;
        if s3 {
            watch_reads(&fx, &[&first, &second])?;
        }
        let (decoding, wait_for_decode) = mpsc::channel();
        let (fetched, wait_for_fetch) = mpsc::channel();
        let wait_for_decode = Mutex::new(wait_for_decode);
        let wait_for_fetch = Mutex::new(wait_for_fetch);
        let (first_hash, second_hash) = (first.hash, second.hash);
        let hook = Arc::new(move |event, hash| {
            let wait = |receiver: &Mutex<mpsc::Receiver<()>>| {
                receiver
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv_timeout(Duration::from_secs(30))
                    .is_ok()
            };
            // Let the second read run while the first pack is in the decoder.
            if event == Event::Fetching && hash == second_hash {
                assert!(
                    wait(&wait_for_decode),
                    "the first pack did not begin decoding"
                );
            } else if event == Event::Fetched && hash == second_hash {
                let _ = fetched.send(());
            } else if event == Event::Decoding && hash == first_hash {
                let _ = decoding.send(());
                assert!(wait(&wait_for_fetch), "the second pack was not prefetched");
            }
        });
        let out = fx.out("overlap");
        let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read(fx.restored(&out, "first"))?, first_bytes);
        assert_eq!(fs::read(fx.restored(&out, "second"))?, second_bytes);
    }
    Ok(())
}

fn random_chunks(fx: &Fixture, name: &str) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 6 * 1024 * 1024];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
    put_manifest(fx, name, &bytes.chunks(1024 * 1024).collect::<Vec<_>>())
}

#[tokio::test]
async fn retiring_holder_follows_counted_holder_in_restore_plan() -> Result<()> {
    let fx = backup(2)?;
    fx.put("file", b"retiring fallback")?;
    fx.run().await?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = 1",
        [],
    )?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    let entry = catalog.restore_entries(1)?.remove(0);
    plan.add(1, entry.hash)?;
    plan.build([1, 2])?;
    assert!(plan.scratch_transaction_open());
    let counted = plan.peek_pack()?.context("counted holder")?;
    assert_eq!(counted.holder, Some(2));
    assert!(!counted.retiring);
    plan.take_pack(&counted)?;
    let fallback = plan.peek_pack()?.context("retiring holder")?;
    assert_eq!(fallback.holder, Some(1));
    assert!(fallback.retiring);
    Ok(())
}

#[tokio::test]
async fn unfinished_restore_plan_finds_a_new_counted_holder() -> Result<()> {
    let fx = backup(2)?;
    fx.put("file", b"new holder")?;
    fx.run().await?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute("DELETE FROM PackCopies WHERE dest_id = 2", [])?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("refresh-plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    let entry = catalog.restore_entries(1)?.remove(0);
    plan.add(1, entry.hash)?;
    plan.build([1, 2])?;
    let first = plan.peek_pack()?.context("first holder")?;
    assert_eq!(first.holder, Some(1));
    plan.take_pack(&first)?;
    db.execute(
        "INSERT INTO PackCopies(pack_id, dest_id, state, recorded_gen)
         VALUES (?1, 2, 'verified', 2)",
        [first.id],
    )?;
    assert_eq!(plan.refresh(1)?, Some(true));
    assert!(plan.scratch_transaction_open());
    let newer = plan.peek_pack()?.context("refreshed holder")?;
    assert_eq!(newer.holder, Some(2));
    plan.take_pack(&newer)?;
    assert!(!plan.rebase(&catalog, 1)?);
    assert!(plan.scratch_transaction_open());
    assert!(plan.peek_pack()?.is_none());
    db.execute(
        "UPDATE PackCopies SET recorded_gen = recorded_gen + 1 WHERE dest_id = 1",
        [],
    )?;
    assert_eq!(plan.refresh(1)?, Some(true));
    assert_eq!(
        plan.peek_pack()?.context("changed copy row")?.holder,
        Some(1)
    );
    Ok(())
}

#[tokio::test]
async fn a_dequeued_holder_does_not_pin_the_catalog_wal() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"checkpoint while destination I/O waits")?;
    fx.run().await?;
    let path = fx.cfg.join("t.db");
    let writer = Connection::open(&path)?;
    writer.pragma_update(None, "wal_autocheckpoint", 0)?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("wal-plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    plan.add(1, catalog.restore_entries(1)?.remove(0).hash)?;
    plan.build([1])?;
    let pack = plan.peek_pack()?.context("counted pack")?;
    plan.take_pack(&pack)?;
    for _ in 0..100 {
        writer.execute(
            "UPDATE DestinationAttempts SET pack_hold_dirty = 1 - pack_hold_dirty",
            [],
        )?;
    }
    let (_, frames, checkpointed): (i64, i64, i64) =
        writer.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    assert!(frames >= 100, "only {frames} frames were written");
    assert_eq!(checkpointed, frames);
    Ok(())
}

#[tokio::test]
async fn a_new_intent_only_pack_counts_as_restore_progress() -> Result<()> {
    let fx = backup(1)?;
    let bytes = b"a fresh pack with only a write intent";
    fx.put("file", bytes)?;
    fx.run().await?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("intent-only-plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    plan.add(1, catalog.restore_entries(1)?.remove(0).hash)?;
    plan.build([1])?;
    let first = plan.peek_pack()?.context("original holder")?;
    plan.take_pack(&first)?;
    let (_, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&bytes[..]])?;
    catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    assert_eq!(plan.refresh(1)?, Some(true));
    let found = plan.peek_pack()?.context("new off-record pack")?;
    assert!(found.holder.is_none());
    Ok(())
}

#[tokio::test]
async fn an_unchanged_off_record_failure_is_tried_only_once() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    let fx = backup(1)?;
    let bytes = b"missing original and missing intent-only pack";
    fx.put("file", bytes)?;
    fx.run().await?;
    let original = encoding(&fx, bytes, 0)?;
    fs::remove_file(pack_path(&fx, 0, &original)?)?;
    let catalog = fx.catalog()?;
    let (_, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&bytes[..]])?;
    let intent = catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    let hash = intent.first().context("intent")?.hash;
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = attempts.clone();
    let db_path = fx.cfg.join("t.db");
    let old_hash = original.pack;
    let out = fx.out("off-record-failure");
    let report = WATCH
        .scope(
            Arc::new(move |event, attempted| {
                if matches!(event, Event::Attempt(_)) && attempted == hash {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Ok(db) = Connection::open(&db_path) {
                        let _ = db.execute(
                            "UPDATE PackCopies SET recorded_gen = recorded_gen + 1
                             WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
                            [old_hash.as_bytes().as_slice()],
                        );
                    }
                }
            }),
            fx.restore_all(&out),
        )
        .await?;
    assert!(!report.is_complete());
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn a_rebased_copy_without_an_open_source_is_not_a_location() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"no matching marker")?;
    fx.run().await?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("unbound-plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    let entry = catalog.restore_entries(1)?.remove(0);
    plan.add(1, entry.hash)?;
    plan.build([1])?;
    plan.bindings(&[])?;
    assert!(!plan.rebase(&catalog, 1)?);
    assert!(plan.peek_pack()?.is_none());
    Ok(())
}

#[tokio::test]
async fn a_rebased_chunk_is_found_by_hash_when_its_row_id_changes() -> Result<()> {
    let fx = backup(2)?;
    fx.put("file", b"same chunk in another catalog image")?;
    fx.run().await?;
    let original = fx.cfg.join("t.db");
    let db = Connection::open(&original)?;
    db.execute("DELETE FROM PackCopies WHERE dest_id = 2", [])?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("rebased-chunk-plan");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    let entry = catalog.restore_entries(1)?.remove(0);
    plan.add(1, entry.hash)?;
    plan.build([1, 2])?;
    let first = plan.peek_pack()?.context("first copy")?;
    plan.take_pack(&first)?;
    let sibling = fx.out("sibling-image.db");
    db.execute(
        "VACUUM INTO ?1",
        [sibling.to_str().context("sibling path")?],
    )?;
    let altered = Connection::open(&sibling)?;
    altered.execute_batch(
        "PRAGMA foreign_keys = OFF;
        UPDATE Chunks SET chunk_id = chunk_id + 1000;
        UPDATE ContentChunks SET chunk_id = chunk_id + 1000;
        UPDATE Contents SET chunk_id = chunk_id + 1000 WHERE form = 1;
        UPDATE Encodings SET chunk_id = chunk_id + 1000;",
    )?;
    altered.execute(
        "INSERT INTO PackCopies(pack_id, dest_id, state, recorded_gen)
        VALUES (?1, 2, 'verified', 2)",
        [first.id],
    )?;
    drop(altered);
    let newer = crate::db::sqlite::SqliteCatalog::open_to_read(&sibling)?;
    assert!(plan.rebase(&newer, 1)?);
    assert_eq!(plan.peek_pack()?.context("rebased copy")?.holder, Some(2));
    Ok(())
}

#[tokio::test]
async fn a_rebase_keeps_done_chunk_locations_for_a_lost_seed() -> Result<()> {
    let fx = backup(2)?;
    fx.put("file", b"completed chunk needed again after a lost seed")?;
    fx.run().await?;
    let original = fx.cfg.join("t.db");
    let db = Connection::open(&original)?;
    db.execute("DELETE FROM PackCopies WHERE dest_id = 2", [])?;
    let chunk: i64 = db.query_row("SELECT chunk_id FROM Chunks LIMIT 1", [], |row| row.get(0))?;
    let catalog = fx.catalog()?;
    let scratch = fx.out("done-chunk-rebase");
    fs::create_dir(&scratch)?;
    let plan = crate::engine::restore::plan::Plan::new(&catalog, &scratch)?;
    plan.add(1, catalog.restore_entries(1)?.remove(0).hash)?;
    plan.build([2])?;
    let first = plan.peek_pack()?.context("first pack")?;
    assert!(first.holder.is_none(), "pack was never recorded at disk 2");
    plan.complete(chunk)?;
    assert!(!plan.needs_pack(first.id)?);
    for _ in 0..3 {
        db.execute(
            "UPDATE DestinationAttempts SET pack_hold_dirty = 1 - pack_hold_dirty",
            [],
        )?;
        assert_eq!(plan.refresh(1)?, Some(false), "done pack is not progress");
    }
    let sibling = fx.out("done-chunk-sibling.db");
    db.execute(
        "VACUUM INTO ?1",
        [sibling.to_str().context("sibling path")?],
    )?;
    let newer = crate::db::sqlite::SqliteCatalog::open_to_read(&sibling)?;
    assert!(!plan.rebase(&newer, 1)?, "done pack is not new work");
    plan.lost_seed(1, 0)?;
    assert!(plan.retry_lost_seeds()?);
    assert!(
        plan.needs_pack(first.id)?,
        "the done chunk cannot be replayed"
    );
    Ok(())
}

#[tokio::test]
async fn unrelated_catalog_commits_do_not_repeat_a_missing_pack() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    let fx = backup(1)?;
    let bytes = b"missing pack with concurrent metadata commits";
    fx.put("file", bytes)?;
    fx.run().await?;
    let source = encoding(&fx, bytes, 0)?;
    fs::remove_file(pack_path(&fx, 0, &source)?)?;
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = attempts.clone();
    let db_path = fx.cfg.join("t.db");
    let out = fx.out("committing-while-restoring");
    let report = WATCH
        .scope(
            Arc::new(move |event, _| {
                if matches!(event, Event::Attempt(_)) {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Ok(db) = Connection::open(&db_path) {
                        let _ = db.execute(
                            "UPDATE DestinationAttempts SET pack_hold_dirty = 1 - pack_hold_dirty",
                            [],
                        );
                    }
                }
            }),
            fx.restore_all(&out),
        )
        .await?;
    assert!(!report.is_complete());
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn restore_uses_retiring_copy_after_counted_copy_disappears() -> Result<()> {
    let fx = backup(2)?;
    let bytes = b"retiring copy supplies the file";
    fx.put("file", bytes)?;
    fx.run().await?;
    let source = encoding(&fx, bytes, 0)?;
    let counted = pack_path(&fx, 1, &source)?;
    fs::remove_file(counted)?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = 1",
        [],
    )?;
    let out = fx.out("retired-restore");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete());
    assert_eq!(fs::read(fx.restored(&out, "file"))?, bytes);
    Ok(())
}

#[tokio::test]
async fn intact_counted_copy_does_not_read_retiring_fallback() -> Result<()> {
    use crate::engine::restore::packs::{Event, WATCH};
    let fx = backup(2)?;
    fx.put("file", b"healthy counted copy")?;
    fx.run().await?;
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = 1",
        [],
    )?;
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = attempts.clone();
    let out = fx.out("healthy-with-fallback");
    let report = WATCH
        .scope(
            Arc::new(move |event, _| {
                if let Event::Attempt(id) = event {
                    seen.lock().unwrap_or_else(PoisonError::into_inner).push(id);
                }
            }),
            fx.restore_all(&out),
        )
        .await?;
    assert!(report.is_complete());
    assert_eq!(
        *attempts.lock().unwrap_or_else(PoisonError::into_inner),
        vec![2]
    );
    Ok(())
}

#[tokio::test]
async fn recovered_restore_replans_from_a_newer_authenticated_catalog() -> Result<()> {
    restore_after_attribute_repack(false, true).await
}

#[tokio::test]
async fn an_empty_file_still_refreshes_a_missing_indirect_value() -> Result<()> {
    restore_after_attribute_repack(false, false).await
}

#[tokio::test]
async fn a_directory_only_selection_refreshes_a_missing_indirect_value() -> Result<()> {
    restore_after_attribute_repack(true, false).await
}

async fn restore_after_attribute_repack(directory: bool, move_body: bool) -> Result<()> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};

    let fx = backup(1)?;
    let content: &[u8] = if move_body {
        b"kept content with a replacement pack"
    } else {
        b""
    };
    let selected = if directory { "selected-dir" } else { "file" };
    let value = vec![b'v'; 100 * 1024];
    let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
    let mut snapshot = test_snapshot(name, &value);
    if directory {
        snapshot.default = crate::utils::attributes::ABSENT;
    }
    let hooks = Hooks {
        attribute_capture: Some(Arc::new(move |path| {
            path.file_name()
                .is_some_and(|name| name == selected)
                .then(|| snapshot.clone())
        })),
        ..Hooks::default()
    };
    if directory {
        fs::create_dir(fx.src.join(selected))?;
        fx.put(
            "outside-selection",
            b"another path in the original publication",
        )?;
    } else {
        fx.put(selected, content)?;
    }
    HOOKS.scope(hooks, fx.run()).await?;
    let old_body = if move_body {
        Some(pack_path(&fx, 0, &encoding(&fx, content, 0)?)?)
    } else {
        None
    };
    let old_value = pack_path(&fx, 0, &encoding(&fx, &value, 0)?)?;
    let dest = fx.dests.first().context("destination")?;
    let store = LocalStore::new(namespace_dir(dest)?);
    let old_head = fx
        .catalog()?
        .destinations()?
        .first()
        .and_then(|d| d.heads.floor)
        .context("first run must publish")?
        .0;
    let cfg = fx.out("older-recovered-catalog");
    crate::engine::create::make_config_dir(&cfg)?;
    let catalog = fx.catalog()?;
    let chunks: Vec<&[u8]> = if move_body {
        vec![content, &value[..]]
    } else {
        vec![&value[..]]
    };
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &chunks)?;
    let intents = catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&store, &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    fx.run().await?;
    fs::remove_file(&old_value)?;
    if let Some(old_body) = old_body.filter(|body| *body != old_value) {
        fs::remove_file(old_body)?;
    }
    let moved = fx.out("moved-destination");
    fs::rename(dest, &moved)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(&moved),
            Some(old_head),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;

    assert_repacked_restore(
        &fx,
        &cfg,
        selected,
        (!directory).then_some(content),
        (name, &value),
    )
    .await
}

async fn assert_repacked_restore(
    fx: &Fixture,
    cfg: &Path,
    selected: &str,
    content: Option<&[u8]>,
    attribute: (&[u8], &[u8]),
) -> Result<()> {
    use crate::utils::attributes::{read_native, test_set_native};
    use std::{io::Read as _, os::fd::AsFd as _};

    let (name, value) = attribute;
    let probe = tempfile::tempdir_in(fx.tmp.path())?;
    let probe_file = if content.is_some() {
        fs::File::create(probe.path().join("file"))?
    } else {
        fs::File::open(probe.path())?
    };
    let native = test_set_native(probe_file.as_fd(), name, value).is_ok();
    let path = fx.src.join(selected);
    let target = content.is_none().then_some(path.as_os_str());
    let selection = select(cfg, "t", target, Some(1))?.context("selected old version")?;
    let out = fx.out("replanned-output");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    let at = fx.restored(&out, selected);
    if let Some(content) = content {
        assert_eq!(fs::read(&at)?, content);
    } else {
        assert!(at.is_dir());
        assert_eq!(report.selected, 0);
    }
    assert!(report.unread_attribute_sets.is_empty(), "{report:?}");
    if native {
        assert!(report.is_complete(), "{report:?}");
        let file = fs::File::open(&at)?;
        let mut actual = Vec::new();
        read_native(file.as_fd(), name, value.len() as u64)?.read_to_end(&mut actual)?;
        assert_eq!(actual, value);
    } else {
        assert!(!report.is_complete(), "{report:?}");
        assert_eq!(
            report.unread_attribute_values,
            [(path, 1, b"user.large".to_vec(), AttributeFailure::Unapplied)]
        );
    }
    assert_eq!(
        crate::engine::scratch::existing_scratch(cfg, |_| {}),
        Vec::<PathBuf>::new()
    );
    Ok(())
}

#[tokio::test]
async fn restore_chooses_a_newer_usable_head_across_two_disks() -> Result<()> {
    let fx = backup(2)?;
    let content = b"newest head contains the replacement";
    fx.put("file", content)?;
    fx.run().await?;
    let original = encoding(&fx, content, 0)?;
    let first = fx.dests.first().context("first disk")?;
    let second = fx.dests.get(1).context("second disk")?;
    let hidden_b = fx.out("hidden-b");
    fs::rename(second, &hidden_b)?;
    fx.put("unrelated", b"only disk a saw this head")?;
    fx.run().await?;
    fs::rename(&hidden_b, second)?;

    let catalog = fx.catalog()?;
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&content[..]])?;
    let second_id = *fx.destination_ids()?.get(1).context("second id")?;
    let intents = catalog.propose_pack(&proposal, &[second_id])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&LocalStore::new(namespace_dir(second)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    let hidden_a = fx.out("hidden-a");
    fs::rename(first, &hidden_a)?;
    fx.run().await?;
    fs::rename(&hidden_a, first)?;
    fs::remove_file(pack_path(&fx, 0, &original)?)?;
    fs::remove_file(pack_path(&fx, 1, &original)?)?;

    let cfg = fx.out("recovered-before-two-heads");
    crate::engine::create::make_config_dir(&cfg)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(first),
            Some(1),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    let selection = select(&cfg, "t", None, Some(1))?.context("old version")?;
    let out = fx.out("newest-head-output");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);
    Ok(())
}

async fn run_recovered_writer(cfg: &Path) -> Result<()> {
    crate::engine::run::run(crate::engine::run::RunBackupRequest {
        label: None,
        name: "t".into(),
        config_dir: cfg.to_path_buf(),
        ignore_rules: crate::engine::walk::IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        lock: crate::engine::lock::CatalogLock::try_acquire(cfg, "t")?,
    })
    .await?;
    Ok(())
}

async fn restore_split_writer_images(higher_missing_tip: bool, budget_chain: bool) -> Result<()> {
    let fx = backup(if budget_chain { 3 } else { 2 })?;
    let content = b"one of two generation-two images has this pack";
    fx.put("file", content)?;
    fx.run().await?;
    let original = encoding(&fx, content, 0)?;
    let first = fx.dests.first().context("first disk")?;
    let second = fx.dests.get(1).context("second disk")?;
    let writer_a = fx.out("writer-a");
    let writer_b = fx.out("writer-b");
    let writer_c = fx.out("writer-c");
    let reader = fx.out("reader");
    for (cfg, dest) in [(&writer_a, first), (&writer_b, second), (&reader, first)] {
        crate::engine::create::make_config_dir(cfg)?;
        Recovery::begin(cfg, "t")?
            .recover(
                &escaped_path(dest),
                Some(1),
                || Ok(Zeroizing::new(fx.phrase.clone())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
    }
    if budget_chain {
        let third = fx.dests.get(2).context("third disk")?;
        crate::engine::create::make_config_dir(&writer_c)?;
        Recovery::begin(&writer_c, "t")?
            .recover(
                &escaped_path(third),
                Some(1),
                || Ok(Zeroizing::new(fx.phrase.clone())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
    }
    let hidden_c = if budget_chain {
        let third = fx.dests.get(2).context("third disk")?;
        let hidden = fx.out("other-writers-hidden-c");
        fs::rename(third, &hidden)?;
        Some(hidden)
    } else {
        None
    };
    let hidden_b = fx.out("writer-a-hidden-b");
    fs::rename(second, &hidden_b)?;
    fx.put("unrelated", b"make a second version")?;
    let missing = if higher_missing_tip {
        let catalog = SqliteCatalog::open(&writer_a.join("t.db"))?;
        let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&writer_a), &[&content[..]])?;
        let id = *fx
            .destination_ids()?
            .first()
            .context("first destination id")?;
        let intent = catalog.propose_pack(&proposal, &[id])?.remove(0);
        store_pack(&LocalStore::new(namespace_dir(first)?), &pack).await?;
        catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        Some(intent.hash)
    } else {
        None
    };
    run_recovered_writer(&writer_a).await?;
    if higher_missing_tip {
        fx.put("more-unrelated", b"make a third version")?;
        run_recovered_writer(&writer_a).await?;
    }
    fs::rename(&hidden_b, second)?;
    let hidden_a = fx.out("writer-b-hidden-a");
    fs::rename(first, &hidden_a)?;
    let catalog = SqliteCatalog::open(&writer_b.join("t.db"))?;
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&writer_b), &[&content[..]])?;
    let id = *fx
        .destination_ids()?
        .get(1)
        .context("second destination id")?;
    let intent = catalog.propose_pack(&proposal, &[id])?.remove(0);
    store_pack(&LocalStore::new(namespace_dir(second)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    run_recovered_writer(&writer_b).await?;
    fs::rename(&hidden_a, first)?;
    if budget_chain {
        fs::rename(
            hidden_c.as_ref().context("hidden third disk")?,
            fx.dests.get(2).context("third disk")?,
        )?;
        run_third_writer(&fx, &writer_c, first, second).await?;
    }
    fs::remove_file(pack_path(&fx, 0, &original)?)?;
    fs::remove_file(pack_path(&fx, 1, &original)?)?;
    if budget_chain {
        fs::remove_file(pack_path(&fx, 2, &original)?)?;
    }
    if let Some(missing) = missing {
        fs::remove_file(crate::engine::testing::pack_path(first, missing)?)?;
    }
    restore_split_reader(&fx, &reader, content, higher_missing_tip, budget_chain).await
}

async fn run_third_writer(fx: &Fixture, writer: &Path, first: &Path, second: &Path) -> Result<()> {
    let hidden_a = fx.out("writer-c-hidden-a");
    let hidden_b = fx.out("writer-c-hidden-b");
    fs::rename(first, &hidden_a)?;
    fs::rename(second, &hidden_b)?;
    for generation in 2..=4 {
        fx.put(&format!("writer-c-{generation}"), b"unrelated bytes")?;
        run_recovered_writer(writer).await?;
    }
    fs::rename(&hidden_a, first)?;
    fs::rename(&hidden_b, second)?;
    Ok(())
}

async fn restore_split_reader(
    fx: &Fixture,
    reader: &Path,
    content: &[u8],
    higher_missing_tip: bool,
    budget_chain: bool,
) -> Result<()> {
    let selection = select(reader, "t", None, Some(1))?.context("old version")?;
    let out = fx.out("same-generation-output");
    let watch = Arc::new(std::sync::Mutex::new(Vec::new()));
    let report = super::super::planned::STAGE_WATCH
        .scope(watch.clone(), async {
            restore(
                selection,
                fx.words()?,
                &RestoreOptions {
                    temp_dir: None,
                    into: out.clone(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await
        })
        .await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(
        *watch.lock().unwrap_or_else(PoisonError::into_inner),
        if budget_chain {
            vec![(4, 1), (3, 2), (2, 3)]
        } else if higher_missing_tip {
            vec![(3, 1), (2, 2)]
        } else {
            vec![(2, 1), (2, 2)]
        }
    );
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);
    Ok(())
}

/// A newer published catalog of another format is not used: the restore goes
/// on with the catalog it began with, and tells what that one cannot give.
#[tokio::test]
async fn a_newer_published_catalog_of_another_format_is_left_unused() -> Result<()> {
    let fx = backup(1)?;
    let content = b"the newer catalog knows another pack";
    fx.put("file", content)?;
    fx.run().await?;
    let original = encoding(&fx, content, 0)?;
    let dest = fx.dests.first().context("disk")?;
    let catalog = fx.catalog()?;
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&content[..]])?;
    let intents = catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    fx.run().await?;
    fs::remove_file(pack_path(&fx, 0, &original)?)?;
    // Not the disk on record: what is off record is found through the head.
    let moved = fx.out("moved");
    fs::rename(dest, &moved)?;
    let cfg = fx.out("older-catalog");
    crate::engine::create::make_config_dir(&cfg)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(&moved),
            Some(1),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;

    let restored = |name: &str| {
        let into = fx.out(name);
        let (cfg, words) = (cfg.clone(), fx.words());
        async move {
            let selection = select(&cfg, "t", None, Some(1))?.context("old version")?;
            let options = RestoreOptions {
                temp_dir: None,
                into,
                overwrite: false,
                wider_modes: false,
            };
            let staged = Arc::new(std::sync::Mutex::new(Vec::new()));
            let report = super::super::planned::STAGE_WATCH
                .scope(staged.clone(), restore(selection, words?, &options))
                .await?;
            let staged = staged.lock().unwrap_or_else(PoisonError::into_inner).len();
            anyhow::Ok((report, staged))
        }
    };
    for image in ["names", "content"] {
        let (report, staged) = crate::engine::format1::WRITTEN_AS
            .scope(
                // The format of an image is its schema.
                (image, "CREATE TABLE Later(x INTEGER PRIMARY KEY) STRICT"),
                Box::pin(restored(&format!("other-{image}"))),
            )
            .await?;
        assert_eq!(staged, 0, "the {image} image of another format was used");
        assert_eq!(report.failed.len(), 1, "{report:?}");
    }
    let (report, staged) = Box::pin(restored("same-format")).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(staged, 1);
    assert_eq!(
        fs::read(fx.restored(&fx.out("same-format"), "file"))?,
        content
    );
    Ok(())
}

#[tokio::test]
async fn same_generation_writers_offer_distinct_reader_images() -> Result<()> {
    Box::pin(restore_split_writer_images(false, false)).await
}

#[tokio::test]
async fn a_missing_higher_tip_does_not_hide_an_intact_lower_tip() -> Result<()> {
    Box::pin(restore_split_writer_images(true, false)).await
}

#[tokio::test]
async fn three_distinct_reader_images_use_three_charges() -> Result<()> {
    Box::pin(restore_split_writer_images(true, true)).await
}

#[tokio::test]
async fn restore_uses_the_last_intact_head_of_four_disks() -> Result<()> {
    let fx = backup(4)?;
    let content = b"the last of four heads has the intact pack";
    fx.put("file", content)?;
    fx.run().await?;
    let original = encoding(&fx, content, 0)?;
    let ids = fx.destination_ids()?;
    let mut replacements = Vec::new();
    for stage in 0..4 {
        let mut hidden = Vec::new();
        for (index, dest) in fx.dests.iter().enumerate() {
            if index != stage {
                let away = fx.out(&format!("hidden-{stage}-{index}"));
                fs::rename(dest, &away)?;
                hidden.push((away, dest));
            }
        }
        let catalog = fx.catalog()?;
        let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&content[..]])?;
        let id = *ids.get(stage).context("destination id")?;
        let intents = catalog.propose_pack(&proposal, &[id])?;
        let intent = intents.first().context("replacement intent")?;
        let dest = fx.dests.get(stage).context("destination")?;
        store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
        catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        fx.run().await?;
        replacements.push(intent.hash);
        for (away, dest) in hidden {
            fs::rename(away, dest)?;
        }
    }
    for (index, dest) in fx.dests.iter().enumerate() {
        fs::remove_file(pack_path(&fx, index, &original)?)?;
        if index < 3 {
            let hash = *replacements.get(index).context("replacement hash")?;
            fs::remove_file(crate::engine::testing::pack_path(dest, hash)?)?;
        }
    }
    let cfg = fx.out("recovered-before-four-heads");
    crate::engine::create::make_config_dir(&cfg)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("first disk")?),
            Some(1),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    let selection = select(&cfg, "t", None, Some(1))?.context("old version")?;
    let out = fx.out("four-head-output");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);
    Ok(())
}

#[tokio::test]
async fn the_same_unhelpful_head_is_staged_once_across_three_disks() -> Result<()> {
    let fx = backup(3)?;
    let content = b"content lost at every original holder";
    fx.put("file", content)?;
    fx.run().await?;
    let original = encoding(&fx, content, 0)?;
    fx.put("unrelated", b"an unrelated second generation")?;
    fx.run().await?;
    let cfg = fx.out("recovered-before-shared-head");
    crate::engine::create::make_config_dir(&cfg)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("first disk")?),
            Some(1),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    for index in 0..3 {
        fs::remove_file(pack_path(&fx, index, &original)?)?;
    }
    let selection = select(&cfg, "t", None, Some(1))?.context("old version")?;
    let out = fx.out("shared-head-output");
    let watch = Arc::new(std::sync::Mutex::new(Vec::new()));
    let report = super::super::planned::STAGE_WATCH
        .scope(watch.clone(), async {
            restore(
                selection,
                fx.words()?,
                &RestoreOptions {
                    temp_dir: None,
                    into: out,
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await
        })
        .await?;
    assert!(!report.is_complete());
    assert_eq!(
        *watch.lock().unwrap_or_else(PoisonError::into_inner),
        vec![(2, 1)]
    );
    Ok(())
}

#[tokio::test]
async fn a_new_catalog_does_not_reuse_a_cached_numeric_pack_key() -> Result<()> {
    let fx = backup(1)?;
    let first_bytes = b"first file keeps its original pack";
    let second_bytes = b"second file needs a later pack";
    fx.put("a", first_bytes)?;
    fx.run().await?;
    fx.put("b", second_bytes)?;
    fx.run().await?;
    let first = encoding(&fx, first_bytes, 0)?;
    let old_second = encoding(&fx, second_bytes, 0)?;
    let dest = fx.dests.first().context("destination")?;
    let cfg = fx.out("catalog-before-key-reuse");
    crate::engine::create::make_config_dir(&cfg)?;
    Recovery::begin(&cfg, "t")?
        .recover(
            &escaped_path(dest),
            Some(2),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;

    let catalog = fx.catalog()?;
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&second_bytes[..]])?;
    let intents = catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    let mut db = Connection::open(fx.cfg.join("t.db"))?;
    let new_key: i64 = db.query_row(
        "SELECT e.key_id FROM Packs p JOIN PackEntries pe USING (pack_id)
         JOIN Encodings e USING (enc_id) WHERE p.hash = ?1 LIMIT 1",
        [intent.hash.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    let spare: i64 = db.query_row("SELECT max(key_id) + 1 FROM Keys", [], |row| row.get(0))?;
    db.pragma_update(None, "foreign_keys", "OFF")?;
    let tx = db.transaction()?;
    for (from, to) in [(first.key_id, spare), (new_key, first.key_id)] {
        tx.execute("UPDATE Keys SET key_id = ?2 WHERE key_id = ?1", [from, to])?;
        tx.execute(
            "UPDATE Encodings SET key_id = ?2 WHERE key_id = ?1",
            [from, to],
        )?;
    }
    // The fixture renumbers explicitly, so SQLite does not advance the
    // allocation sequence as an INSERT would.
    tx.execute(
        "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'Keys'",
        [spare],
    )?;
    tx.commit()?;
    catalog.check()?;
    fx.run().await?;
    fs::remove_file(pack_path(&fx, 0, &old_second)?)?;

    let selection = select(&cfg, "t", None, Some(2))?.context("older version")?;
    let out = fx.out("reused-key-output");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "a"))?, first_bytes);
    assert_eq!(fs::read(fx.restored(&out, "b"))?, second_bytes);
    Ok(())
}

#[tokio::test]
async fn restore_skips_a_pack_whose_wrap_disappeared_after_selection() -> Result<()> {
    let fx = backup(1)?;
    let content = b"two encodings after a lazy wrap loss";
    fx.put("file", content)?;
    fx.run().await?;
    let first = encoding(&fx, content, 0)?;
    let catalog = fx.catalog()?;
    let (pack, proposal) = seal_pack(&catalog, &Scratch::new(&fx.cfg), &[&content[..]])?;
    let intents = catalog.propose_pack(&proposal, &fx.destination_ids()?)?;
    let intent = intents.first().context("alternate encoding intent")?;
    let dest = fx.dests.first().context("destination")?;
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    let selection = select(&fx.cfg, "t", None, Some(1))?.context("version")?;
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "DELETE FROM SessionWraps
             WHERE session_id = (SELECT session_id FROM Keys WHERE key_id = ?1)",
        [first.key_id],
    )?;
    let out = fx.out("lost-wrap");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "file"))?, content);
    Ok(())
}
