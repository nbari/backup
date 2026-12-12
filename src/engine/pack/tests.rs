use super::*;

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
    let scratch = Scratch::new(dir.path());
    let recipient = PublicKey::from(&x25519_dalek::StaticSecret::from([42; 32]));
    let mut builders = (0..40)
        .map(|_| PackBuilder::new(&scratch.clone()))
        .collect::<Result<Vec<_>>>()?;
    for builder in &mut builders {
        builder.push(b"a chunk", &[7; 32])?;
    }
    let finished = builders
        .into_iter()
        .map(|b| b.finish(&recipient))
        .collect::<Result<Vec<_>>>()?;
    let kept = finished
        .iter()
        .filter(|(pack, _)| pack.in_memory().is_some())
        .count();
    assert!(kept > 0 && kept < finished.len());
    let mut next = PackBuilder::new(&scratch)?;
    next.push(b"a chunk", &[7; 32])?;
    assert!(next.finish(&recipient)?.0.in_memory().is_none());

    let queued = finished.first().context("no packs")?.0.clone();
    assert!(queued.in_memory().is_some());
    drop(finished);
    assert!(queued.in_memory().is_some());
    let mut next = PackBuilder::new(&scratch)?;
    next.push(b"a chunk", &[7; 32])?;
    assert!(next.finish(&recipient)?.0.in_memory().is_some());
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
