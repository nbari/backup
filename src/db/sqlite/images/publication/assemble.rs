use std::{
    fs::{File, OpenOptions},
    io::{Read as _, Seek as _},
    os::unix::fs::{FileExt as _, OpenOptionsExt as _},
    path::Path,
};

use anyhow::{Context as _, Result, ensure};

use super::{build_map::PAGE, plan::PieceEvidence, staged::StagedPieces};
use crate::format1::{
    page_map::{PageMap, PageRun, PieceRecord},
    sign::BackupId,
};

#[derive(Clone, Copy)]
struct Placement {
    position: u32,
    run: PageRun,
}

pub(super) fn image(
    path: &Path,
    expected: (u64, blake3::Hash),
    map: &PageMap,
    stored: &StagedPieces,
    (previous, current): (Option<(&PageMap, &[PieceEvidence])>, &Path),
    backup: &BackupId,
    scratch: &Path,
) -> Result<Vec<PieceEvidence>> {
    ensure!(
        (map.image_len(), map.digest()) == expected,
        "Unexpected image extent or digest"
    );
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut by_piece = vec![Vec::new(); map.pieces().len()];
    let mut position = 0;
    for &run in map.runs() {
        by_piece
            .get_mut(usize::try_from(run.piece)?)
            .context("Unknown mapped piece")?
            .push(Placement { position, run });
        position += u32::from(run.pages);
    }
    let current = previous
        .map(|_| super::super::mark::open_image(current).map(|(file, _)| file))
        .transpose()?;
    let mut pieces = Vec::with_capacity(by_piece.len());
    for (piece, runs) in map.pieces().iter().zip(by_piece) {
        let evidence = if let Some(ciphertext) = stored.find(piece.hash().as_bytes()) {
            ensure!(
                ciphertext.digest().len == piece.length(),
                "Changed staged piece extent"
            );
            let mut wire = Vec::with_capacity(usize::try_from(piece.length())?);
            ciphertext.encode(&mut wire)?;
            let mut plain = Vec::with_capacity(usize::from(piece.pages()) * PAGE);
            piece
                .open_piece(&wire, backup, scratch)?
                .read_to_end(&mut plain)?;
            write_piece(&output, runs, &mut plain, None)?
        } else {
            let inherited = original(piece, previous)?;
            let file = current.as_ref().context("Missing current image")?;
            let mut plain = vec![0; usize::from(piece.pages()) * PAGE];
            write_piece(&output, runs, &mut plain, Some((file, inherited)))?
        };
        pieces.push(evidence);
    }
    output.rewind()?;
    let digest = blake3::Hasher::new().update_reader(&mut output)?.finalize();
    ensure!(
        (output.metadata()?.len(), digest) == expected,
        "Assembled image differs"
    );
    Ok(pieces)
}

fn original<'a>(
    piece: &PieceRecord,
    previous: Option<(&PageMap, &'a [PieceEvidence])>,
) -> Result<&'a PieceEvidence> {
    let (map, evidence) = previous.context("Piece is missing from staging")?;
    let index = map
        .pieces()
        .binary_search_by_key(piece.hash().as_bytes(), |record| *record.hash().as_bytes())
        .map_err(|_| anyhow::anyhow!("Piece is missing from the original map"))?;
    let record = map
        .pieces()
        .get(index)
        .context("Missing original piece record")?;
    ensure!(record.same_record(piece), "Inherited piece record changed");
    evidence
        .get(index)
        .context("Missing original piece evidence")
}

fn write_piece(
    output: &File,
    runs: Vec<Placement>,
    plain: &mut [u8],
    previous: Option<(&File, &PieceEvidence)>,
) -> Result<PieceEvidence> {
    let mut evidence = vec![None; plain.len() / PAGE];
    for Placement { position, run } in runs {
        let start = usize::from(run.first_slot);
        let end = start + usize::from(run.pages);
        let pages = plain
            .get_mut(start * PAGE..end * PAGE)
            .context("Invalid piece slots")?;
        let slots = evidence
            .get_mut(start..end)
            .context("Invalid evidence slots")?;
        for (offset, (slot, page)) in slots
            .iter_mut()
            .zip(pages.as_chunks_mut::<PAGE>().0)
            .enumerate()
        {
            if slot.is_none() {
                let hash = match previous {
                    Some((file, original)) => inherit(
                        file,
                        original,
                        start + offset,
                        position as usize + offset,
                        page,
                    )?,
                    None => blake3::hash(page),
                };
                *slot = Some(hash);
            }
        }
        output.write_all_at(pages, u64::from(position) * PAGE as u64)?;
    }
    Ok(evidence)
}

fn inherit(
    file: &File,
    original: &PieceEvidence,
    slot: usize,
    position: usize,
    page: &mut [u8],
) -> Result<blake3::Hash> {
    let original = original
        .get(slot)
        .copied()
        .flatten()
        .context("Inherited slot has no original page")?;
    file.read_exact_at(page, position as u64 * PAGE as u64)?;
    ensure!(
        blake3::hash(page) == original,
        "Inherited page differs from its original hash"
    );
    Ok(original)
}
