use super::*;
use crate::storage::spool::PACK_MEMORY;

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
            .finish(&recipient)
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
        .map(|b| b.finish(&recipient))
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
    let (next, _) = next.finish(&recipient)?;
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
fn a_spool_write_failure_burns_the_sequence_and_poisons_the_builder() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::with_pack_budget(dir.path().join("missing"), SALT_LEN);
    let mut builder = PackBuilder::with_spool(scratch.pack_spool(SALT_LEN)?)?;
    let naming_key = [7; 32];
    let err = builder
        .push(b"a chunk", &naming_key)
        .err()
        .context("spool write succeeded")?;
    assert_eq!(
        err.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
    assert!(builder.entries.is_empty());
    assert!(builder.push(b"another chunk", &naming_key).is_err());
    assert_eq!(builder.sealer.seal(b"another chunk", &naming_key)?.seq, 1);
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let err = builder
        .finish(&recipient)
        .err()
        .context("poisoned pack finished")?;
    assert_eq!(err.to_string(), "Writing the pack spool failed");
    assert_eq!(scratch.pack_memory_left(), SALT_LEN);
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
    let (pack, proposal) = builder.finish(&recipient)?;
    assert_eq!(proposal.entries.len(), 8);
    assert!(proposal.entries.last().context("no last encoding")?.offset <= PACK_TARGET as u64);
    assert!(pack.digest().len > PACK_TARGET as u64);
    assert!(pack.digest().len <= PACK_MAX as u64);
    Ok(())
}
