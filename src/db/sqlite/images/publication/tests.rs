use anyhow::Context as _;

use super::*;
use crate::format1::{
    page_map::{PageRun, PieceRecord},
    random::PieceKey,
};

fn map(record: PieceRecord, slots: impl IntoIterator<Item = u16>, bytes: &[u8]) -> Result<PageMap> {
    let runs: Vec<_> = slots
        .into_iter()
        .map(|first_slot| PageRun {
            piece: 0,
            first_slot,
            pages: 1,
        })
        .collect();
    Ok(PageMap::new(
        u32::try_from(runs.len())?,
        blake3::hash(bytes),
        None,
        vec![record],
        runs,
    )?)
}

#[test]
fn slot_alias_checks_ciphertext_and_independent_original_slots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = dir.path();
    let backup = BackupId::parse(&[88; 32])?;
    let (zero, one) = ([0; build_map::PAGE], [1; build_map::PAGE]);
    let (piece, wire) = crate::format1::piece::seal(&[zero, one].concat(), &backup, scratch)?;
    let mut stage = Staging::new(&Scratch::new(scratch));
    stage.push(&piece, &wire)?;
    let stage = stage.finish();
    assert!(stage.spilled());
    let original = map(piece.clone(), [0, 1], &[zero, one].concat())?;
    let old_file = scratch.join("old");
    let checked = assemble::image(
        &old_file,
        (original.image_len(), original.digest()),
        &original,
        &stage,
        (None, &old_file),
        &backup,
        scratch,
    )?;

    let order = [0, 1].into_iter().chain(std::iter::repeat_n(0, 299));
    let replacement: Vec<_> = order
        .clone()
        .flat_map(|slot| if slot == 0 { &zero } else { &one })
        .copied()
        .collect();
    let aliases = map(piece.clone(), order, &replacement)?;
    let empty = Staging::new(&Scratch::new(scratch)).finish();
    let current = scratch.join("current");
    std::fs::write(&current, &replacement)?;
    let reassemble = |name: &str, aliases: &PageMap| {
        assemble::image(
            &scratch.join(name),
            (aliases.image_len(), aliases.digest()),
            aliases,
            &empty,
            (Some((&original, &checked)), &current),
            &backup,
            scratch,
        )
    };
    reassemble("aliases", &aliases)?;
    assert_eq!(std::fs::read(scratch.join("aliases"))?, replacement);

    let wrong = PieceRecord::new(
        piece.hash(),
        piece.length(),
        piece.pages(),
        PieceKey::parse(&[0; 32])?,
    )?;
    let wrong = map(wrong, [0], &zero)?;
    assert!(
        reassemble("wrong-key", &wrong)
            .err()
            .is_some_and(|e| e.to_string().contains("record changed"))
    );
    let wrong = map(piece.clone(), [1], &zero)?;
    assert!(
        reassemble("wrong-slot", &wrong)
            .err()
            .is_some_and(|e| e.to_string().contains("original hash"))
    );

    std::fs::OpenOptions::new()
        .write(true)
        .open(&current)?
        .write_all(&one)?;
    assert!(
        reassemble("wrong-original", &aliases)
            .err()
            .is_some_and(|e| e.to_string().contains("original hash"))
    );

    let mut wrong = wire;
    *wrong.last_mut().context("Missing piece ciphertext")? ^= 1;
    let mut stage = Staging::new(&Scratch::new(scratch));
    stage.push(&piece, &wrong)?;
    assert!(
        assemble::image(
            &scratch.join("ciphertext"),
            (original.image_len(), original.digest()),
            &original,
            &stage.finish(),
            (None, &old_file),
            &backup,
            scratch
        )
        .err()
        .is_some_and(|e| e.to_string().contains("piece hash"))
    );
    let names = PageMap::new(
        2,
        original.digest(),
        Some(original.digest()),
        vec![piece],
        original.runs().to_vec(),
    )?;
    assert!(
        ManifestMaps::new(names, original)
            .err()
            .is_some_and(|e| e.to_string().contains("piece in two images"))
    );
    Ok(())
}
