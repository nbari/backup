use super::*;
use crate::storage::spool::PACK_MEMORY;

/// No pack is longer than a part of an upload to S3: a run sends each pack
/// there in one put, so what lands of a pack is the whole object or nothing.
/// A pack in parts is only the store's case
/// (`a_stopped_upload_in_parts_is_swept_and_the_pack_is_sent_whole_again`).
const _: () = assert!(PACK_MAX as u64 <= crate::storage::s3::PART);

#[test]
fn a_map_with_other_bytes_cannot_be_proposed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let mut builder = PackBuilder::new(&scratch)?;
    builder.push(b"a chunk", &[7; 32])?;
    builder.entries.first_mut().context("no entry")?.digest.hash = [0; 32];
    assert!(
        builder
            .finish(&[recipient])
            .err()
            .context("invalid map was accepted")?
            .to_string()
            .contains("digest")
    );
    Ok(())
}

#[test]
fn many_builders_and_queued_packs_share_one_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::with_pack_budget(dir.path(), PACK_MEMORY);
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let mut builders = (0..40)
        .map(|_| PackBuilder::new(&scratch.clone()))
        .collect::<Result<Vec<_>>>()?;
    let reserved = PACK_MEMORY / PACK_MAX;
    assert_eq!(
        scratch.pack_memory_left(),
        PACK_MEMORY - reserved * PACK_MAX
    );
    for builder in &mut builders {
        builder.push(b"a chunk", &[7; 32])?;
    }
    let finished = builders
        .into_iter()
        .map(|b| b.finish(&[recipient]))
        .collect::<Result<Vec<_>>>()?;
    let kept: Vec<_> = finished
        .iter()
        .filter_map(|(pack, _)| pack.in_memory())
        .collect();
    assert_eq!(kept.len(), reserved);
    let queued_bytes = kept.iter().map(|bytes| bytes.len()).sum::<usize>();
    assert_eq!(scratch.pack_memory_left(), PACK_MEMORY - queued_bytes);
    let mut next = PackBuilder::new(&scratch)?;
    assert_eq!(
        scratch.pack_memory_left(),
        PACK_MEMORY - queued_bytes - PACK_MAX
    );
    next.push(b"a chunk", &[7; 32])?;
    let (next, _) = next.finish(&[recipient])?;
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
fn a_failed_append_burns_its_sequence_and_keeps_the_pack_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    let reserved = SALT_LEN + framed_len(1);
    let scratch = Scratch::with_pack_budget(&missing, reserved);
    let mut builder = PackBuilder::with_spool(scratch.pack_spool(reserved)?)?;
    let naming_key = [7; 32];
    builder.push(b"x", &naming_key)?;
    let err = builder
        .push(b"a chunk", &naming_key)
        .err()
        .context("spool write succeeded")?;
    assert_eq!(
        err.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );

    std::fs::create_dir(missing)?;
    builder.push(b"a chunk", &naming_key)?;
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let (pack, proposal) = builder.finish(&[recipient])?;
    assert!(pack.in_memory().is_none());
    assert_eq!(
        proposal
            .entries
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        [0, 2]
    );
    assert_eq!(scratch.pack_memory_left(), reserved);
    Ok(())
}

#[test]
fn a_pack_cuts_at_the_first_encoding_past_the_target() -> Result<()> {
    use rand::{Rng, SeedableRng};

    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let mut builder = PackBuilder::new(&scratch)?;
    let mut bytes = vec![0; MAX_CHUNK_LEN];
    rand::rngs::StdRng::seed_from_u64(7).fill_bytes(&mut bytes);
    for i in 0..8 {
        *bytes.first_mut().context("empty chunk")? = i;
        assert_eq!(builder.push(&bytes, &[7; 32])?, i == 7);
    }
    assert!(builder.push(b"another chunk", &[7; 32]).is_err());
    let (pack, proposal) = builder.finish(&[recipient])?;
    assert_eq!(proposal.entries.len(), 8);
    assert!(proposal.entries.last().context("no last encoding")?.offset <= PACK_TARGET as u64);
    assert!(pack.digest().len > PACK_TARGET as u64);
    assert!(pack.digest().len <= PACK_MAX as u64);
    Ok(())
}

#[test]
fn a_pack_cuts_at_the_encoding_count_limit_below_the_size_target() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let mut builder = PackBuilder::new(&scratch)?;
    for seq in 0..65_536_u32 {
        assert_eq!(builder.push(&seq.to_le_bytes(), &[7; 32])?, seq == 65_535);
    }
    assert!(builder.push(b"another chunk", &[7; 32]).is_err());
    let (pack, proposal) = builder.finish(&[recipient])?;
    assert_eq!(proposal.entries.len(), 65_536);
    assert!(pack.digest().len < PACK_TARGET as u64);
    Ok(())
}
