use super::*;
use crate::{
    db::sqlite::EncodingSource,
    engine::{pack::PackBuilder, recover::Recovery, testing::namespace_dir},
    storage::{
        ObjectKey,
        local::LocalStore,
        s3::{mock, names::Root},
        spool::Scratch,
        store_pack,
    },
    utils::chunk::{MAX_CHUNK_LEN, MIN_ENCODING_LEN, framed_len},
};
use rusqlite::{Connection, params};
use std::sync::PoisonError;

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
    let mut large = vec![b'a'; 1024 * 1024];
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
    let mut builder = PackBuilder::new(&scratch)?;
    builder.push(content, &fx.naming_key)?;
    let (pack, proposal) = builder.finish(&catalog.public_key()?)?;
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
        "UPDATE KeyWraps SET wrapped = zeroblob(length(wrapped)) WHERE key_id = ?1",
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
    for len in [MIN_ENCODING_LEN - 1, framed_len(MAX_CHUNK_LEN) + 1] {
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
    assert!(!mock.state().log.iter().any(|line| line.contains(&prefix)));
    Ok(())
}

#[tokio::test]
async fn intact_chunks_with_the_wrong_content_digest_are_not_published() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"intact")?;
    fx.run().await?;
    Connection::open(fx.cfg.join("t.db"))?
        .execute("UPDATE Contents SET hash = ?1", [fx.id(b"forged")])?;
    let out = fx.out("wrong-content");
    let report = fx.restore_all(&out).await?;
    let [(_, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert!(reason.contains("not the content on record"), "{reason}");
    assert!(!fx.restored(&out, "file").exists());
    Ok(())
}

async fn two_chunks() -> Result<(Fixture, Vec<u8>)> {
    let fx = backup(1)?;
    // Equal lengths keep the manifest's offsets valid when the chunks swap.
    let mut content = vec![b'a'; 1024 * 1024];
    content.extend(std::iter::repeat_n(b'b', 1024 * 1024));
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
    assert_unpublished(&fx, "content decryption failed").await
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
    let mut large = vec![b'a'; 1024 * 1024];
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
    fs::create_dir(&cfg)?;
    let recovered = Recovery::begin(&cfg, "t")?
        .recover(&escaped_path(b), None, || {
            Ok(Zeroizing::new(fx.mnemonic.to_string()))
        })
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
async fn pack_chunks(fx: &Fixture, chunks: &[&[u8]]) -> Result<crate::db::sqlite::PackProposal> {
    let catalog = fx.catalog()?;
    let scratch = Scratch::new(&fx.cfg);
    let mut builder = PackBuilder::new(&scratch)?;
    for chunk in chunks {
        builder.push(chunk, &fx.naming_key)?;
    }
    let (pack, proposal) = builder.finish(&catalog.public_key()?)?;
    let dests = fx.destination_ids()?;
    let intents = catalog.propose_pack(&proposal, &dests)?;
    let ([dest], [intent]) = (fx.dests.as_slice(), intents.as_slice()) else {
        return Err(anyhow!("expected one destination"));
    };
    store_pack(&LocalStore::new(namespace_dir(dest)?), &pack).await?;
    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    Ok(proposal)
}

fn put_manifest(fx: &Fixture, path: &str, chunks: &[&[u8]]) -> Result<Vec<u8>> {
    use crate::{db::sqlite::ManifestChunk, utils::chunk::ChunkHash};

    let bytes = chunks.concat();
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
        .record_content(&fx.id(&bytes), bytes.len() as u64, manifest)?;
    fx.put(path, &bytes)?;
    Ok(bytes)
}

type Reads = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// Move the fixture's pack reads to S3 and record each GET and its Range header.
fn watch_reads(fx: &Fixture, packs: &[&crate::db::sqlite::PackProposal]) -> Result<Reads> {
    let [dest] = fx.dests.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    let (mock, _) = mock::shared();
    let prefix = format!("restore-plan-{:032x}", rand::random::<u128>());
    let catalog = fx.catalog()?;
    let root = Root::new(Some(&prefix), &Namespace::of(&catalog.public_key()?));
    for pack in packs {
        let path = crate::engine::testing::pack_path(dest, pack.hash)?;
        let key = root.name(&ObjectKey::Pack(pack.hash, pack.len));
        mock.state().objects.insert(key, fs::read(path)?);
    }
    let reads = Reads::default();
    let hook = reads.clone();
    mock.add_hook(move |request, _| {
        if request.method == "GET"
            && request.key.starts_with(root.as_str())
            && let Some((_, hash)) = request.key.rsplit_once('/')
        {
            hook.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((hash.to_string(), request.headers.get("range").cloned()));
        }
        None
    });
    Connection::open(fx.cfg.join("t.db"))?.execute(
        "UPDATE Destinations SET kind = 's3', target = ?1",
        [format!("s3://mock/bucket/{prefix}")],
    )?;
    Ok(reads)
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
    fx.put("quick", quick)?;
    for (index, head) in heads.iter().enumerate() {
        put_manifest(&fx, &format!("dir-{index}/file"), &[head.as_bytes(), tail])?;
    }
    fx.run().await?;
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
    let mut gap = vec![0; 128 * 1024];
    let mut distant = vec![0; 512 * 1024];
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
    let [a, _, b, _, c] = pack.entries.as_slice() else {
        return Err(anyhow!("unexpected pack layout"));
    };
    assert_eq!(
        *reads.lock().unwrap_or_else(PoisonError::into_inner),
        [
            (
                pack.hash.to_string(),
                Some(format!(
                    "bytes={}-{}",
                    a.offset,
                    b.offset + b.digest.len - 1
                ))
            ),
            (
                pack.hash.to_string(),
                Some(format!(
                    "bytes={}-{}",
                    c.offset,
                    c.offset + c.digest.len - 1
                ))
            ),
        ]
    );
    assert_eq!(fs::read(fx.restored(&out, "c"))?, b"charlie");
    Ok(())
}

#[tokio::test]
async fn zero_chunks_restore_as_internal_and_trailing_holes() -> Result<()> {
    use rustix::fs::{SeekFrom, seek};

    const BLOCK: usize = 1024 * 1024;
    let fx = backup(1)?;
    let a = vec![b'a'; BLOCK];
    let b = vec![b'b'; BLOCK];
    let zero = vec![0; BLOCK];
    pack_chunks(&fx, &[&a, &b, &zero]).await?;
    let expected = put_manifest(&fx, "sparse", &[&a, &zero, &b, &zero])?;
    fx.put("twin", &expected)?;
    fx.run().await?;

    let out = fx.out("sparse");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");

    // Some filesystems report only the implicit hole at EOF. Probe a file on
    // the same filesystem to tell whether it reports real holes.
    let probe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(fx.out("hole-probe"))?;
    probe.set_len(expected.len() as u64)?;
    probe.write_all_at(&a, 0)?;
    let reports_holes = seek(&probe, SeekFrom::Hole(0)).is_ok_and(|offset| offset == BLOCK as u64);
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
            assert_eq!(
                seek(&file, SeekFrom::Data((3 * BLOCK) as u64)),
                Err(rustix::io::Errno::NXIO)
            );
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
    assert_eq!(
        *reads.lock().unwrap_or_else(PoisonError::into_inner),
        [(pack.hash.to_string(), None)]
    );
    assert!(!fx.restored(&out, "bad").exists());
    assert_eq!(fs::read(fx.restored(&out, "good"))?, good);
    Ok(())
}
