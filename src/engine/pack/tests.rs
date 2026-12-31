use super::{testing::Writing, *};
use crate::{
    format1::{
        pack::{PACK_TARGET, PackExtent},
        padding::padme,
    },
    storage::spool::PACK_MEMORY,
    utils::chunk::MAX_CHUNK_LEN,
};

/// No pack is longer than a part of an upload to S3: a run sends each pack
/// there in one put, so what lands of a pack is the whole object or nothing.
/// A pack in parts is only the store's case
/// (`a_stopped_upload_in_parts_is_swept_and_the_pack_is_sent_whole_again`).
const _: () = assert!(MAX_PACK_LEN <= crate::storage::s3::PART);

#[test]
fn a_map_with_other_bytes_cannot_be_proposed() -> Result<()> {
    let w = Writing::new()?;
    let scratch = Scratch::new(w.dir.path());
    let mut builder = w.builder(&scratch)?;
    w.push(&mut builder, b"a chunk")?;
    builder.entries.first_mut().context("no entry")?.digest.hash = [0; 32];
    assert!(
        builder
            .finish()
            .err()
            .context("invalid map was accepted")?
            .to_string()
            .contains("digest")
    );
    Ok(())
}

#[test]
fn a_finished_pack_is_padded_and_brings_its_one_key() -> Result<()> {
    let w = Writing::new()?;
    let scratch = Scratch::new(w.dir.path());
    let mut builder = w.builder(&scratch)?;
    for chunk in [b"first".as_slice(), b"second", b"first"] {
        w.push(&mut builder, chunk)?;
    }
    let (pack, proposal) = builder.finish()?;
    assert_eq!(proposal.entries.len(), 2);
    let last = proposal.entries.last().context("no encoding")?;
    assert_eq!(proposal.body_len, last.offset + last.digest.len);
    assert_eq!(proposal.len, padme(proposal.body_len)?);
    assert!(proposal.len > proposal.body_len);
    PackExtent::new(proposal.body_len, proposal.len)?;
    assert_eq!(pack.digest().len, proposal.len);
    assert_eq!(&pack.digest().hash, proposal.hash.as_bytes());
    let keys = proposal.keys.as_ref().context("no new key")?;
    assert!(keys.session() == &w.sessions.ident());
    let [key] = keys.keys() else {
        anyhow::bail!("expected one key");
    };
    assert!(
        proposal
            .entries
            .iter()
            .all(|entry| entry.key.as_slice() == key.as_bytes())
    );
    assert_eq!(
        proposal
            .entries
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    Ok(())
}

#[test]
fn many_builders_and_queued_packs_share_one_budget() -> Result<()> {
    let w = Writing::new()?;
    let scratch = Scratch::with_pack_budget(w.dir.path(), PACK_MEMORY);
    let max = spool_len()?;
    let mut builders = (0..40)
        .map(|_| w.builder(&scratch))
        .collect::<Result<Vec<_>>>()?;
    let reserved = PACK_MEMORY / max;
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY - reserved * max);
    for builder in &mut builders {
        w.push(builder, b"a chunk")?;
    }
    let finished = builders
        .into_iter()
        .map(PackBuilder::finish)
        .collect::<Result<Vec<_>>>()?;
    let kept: Vec<_> = finished
        .iter()
        .filter_map(|(pack, _)| pack.in_memory())
        .collect();
    assert_eq!(kept.len(), reserved);
    let queued_bytes = kept.iter().map(|bytes| bytes.len()).sum::<usize>();
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY - queued_bytes);
    let mut next = w.builder(&scratch)?;
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY - queued_bytes - max);
    w.push(&mut next, b"a chunk")?;
    let (next, _) = next.finish()?;
    let next_len = next.in_memory().context("next pack went to disk")?.len();
    assert_eq!(
        scratch.pack_memory_left(),
        PACK_MEMORY - queued_bytes - next_len
    );
    drop(next);

    let queued = finished.first().context("no packs")?.0.clone();
    drop(finished);
    let queued_len = queued
        .in_memory()
        .context("queued pack went to disk")?
        .len();
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY - queued_len);
    drop(queued);
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY);
    Ok(())
}

#[test]
fn a_failed_seal_or_write_spends_its_sequence_and_a_failed_write_ends_the_pack() -> Result<()> {
    let w = Writing::new()?;
    let missing = w.dir.path().join("missing");
    // The salt and one sealed byte fit in memory; the next write needs a file.
    let reserved = usize::try_from(SALT_LEN)? + 1 + 16;
    let scratch = Scratch::with_pack_budget(&missing, reserved);
    let mut builder =
        PackBuilder::with_spool(scratch.pack_spool(reserved)?, w.sessions.pack_key()?)?;
    assert!(w.push(&mut builder, b"").is_err());
    w.push(&mut builder, b"x")?;
    assert_eq!(
        builder
            .entries
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        [1]
    );
    let err = w
        .push(&mut builder, b"a chunk")
        .err()
        .context("spool write succeeded")?;
    assert_eq!(
        err.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
    std::fs::create_dir(missing)?;
    assert!(w.push(&mut builder, b"another chunk").is_err());
    assert!(builder.finish().is_err());
    Ok(())
}

#[test]
fn a_pack_cuts_at_the_first_encoding_past_the_target() -> Result<()> {
    use rand::{Rng, SeedableRng};

    let w = Writing::new()?;
    let scratch = Scratch::new(w.dir.path());
    let mut builder = w.builder(&scratch)?;
    let mut bytes = vec![0; MAX_CHUNK_LEN];
    rand::rngs::StdRng::seed_from_u64(7).fill_bytes(&mut bytes);
    for i in 0..8 {
        *bytes.first_mut().context("empty chunk")? = i;
        assert_eq!(w.push(&mut builder, &bytes)?, i == 7);
    }
    assert!(w.push(&mut builder, b"another chunk").is_err());
    let (pack, proposal) = builder.finish()?;
    assert_eq!(proposal.entries.len(), 8);
    assert!(proposal.entries.last().context("no last encoding")?.offset < PACK_TARGET);
    assert!(proposal.body_len >= PACK_TARGET);
    assert!(pack.digest().len <= MAX_PACK_LEN);
    Ok(())
}

#[test]
fn a_pack_cuts_at_the_encoding_count_limit_below_the_size_target() -> Result<()> {
    let w = Writing::new()?;
    let scratch = Scratch::new(w.dir.path());
    let mut builder = w.builder(&scratch)?;
    for seq in 0..65_536_u32 {
        assert_eq!(w.push(&mut builder, &seq.to_le_bytes())?, seq == 65_535);
    }
    assert!(w.push(&mut builder, b"another chunk").is_err());
    let (_, proposal) = builder.finish()?;
    assert_eq!(proposal.entries.len(), 65_536);
    assert!(proposal.body_len < PACK_TARGET);
    Ok(())
}
