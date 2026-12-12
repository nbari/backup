use super::*;
use crate::{
    db::sqlite::EncodingSource,
    engine::{pack::PackBuilder, recover::Recovery, testing::namespace_dir},
    storage::{local::LocalStore, s3::mock, spool::Scratch, store_pack},
    utils::chunk::{MAX_CHUNK_LEN, MIN_ENCODING_LEN, framed_len},
};
use rusqlite::Connection;

fn encoding(fx: &Fixture, content: &[u8], seq: u64) -> Result<EncodingSource> {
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

fn pack_path(fx: &Fixture, dest: usize, encoding: &EncodingSource) -> Result<PathBuf> {
    let dest = fx
        .dests
        .get(dest)
        .ok_or_else(|| anyhow!("no destination {dest}"))?;
    let name = encoding.pack.to_hex();
    Ok(namespace_dir(dest)?
        .join("packs")
        .join(name.get(..2).ok_or_else(|| anyhow!("missing pack shard"))?)
        .join(name))
}

fn damage_encoding(path: &Path, encoding: &EncodingSource) -> Result<()> {
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut byte = [0];
    file.read_exact_at(&mut byte, encoding.offset)?;
    let [prior] = byte;
    file.write_all_at(&[prior ^ 1], encoding.offset)?;
    Ok(())
}

#[tokio::test]
async fn a_tampered_pack_fails_only_files_that_need_the_damaged_chunk() -> Result<()> {
    let fx = backup_with_layout(1, Layout::Packs)?;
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
    let fx = backup_with_layout(2, Layout::Packs)?;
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
async fn a_chunk_can_use_another_encoding_when_its_first_key_cannot_open() -> Result<()> {
    let fx = backup_with_layout(1, Layout::Packs)?;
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
    Ok(())
}

#[tokio::test]
async fn a_range_out_of_bounds_is_refused_before_reading_the_pack() -> Result<()> {
    let fx = backup_with_layout(1, Layout::Packs)?;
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
    let fx = backup_with_layout(1, Layout::Packs)?;
    fx.put("file", b"intact")?;
    fx.run().await?;
    Connection::open(fx.cfg.join("t.db"))?
        .execute("UPDATE Files SET hash = ?1", [fx.id(b"forged")])?;
    let out = fx.out("wrong-content");
    let report = fx.restore_all(&out).await?;
    let [(_, reason)] = report.failed.as_slice() else {
        return Err(anyhow!("unexpected restore result: {report:?}"));
    };
    assert!(reason.contains("not the content on record"), "{reason}");
    assert!(!fx.restored(&out, "file").exists());
    Ok(())
}

#[tokio::test]
async fn a_two_destination_pack_backup_recovers_and_restores_from_b_alone() -> Result<()> {
    let fx = backup_with_layout(2, Layout::Packs)?;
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
