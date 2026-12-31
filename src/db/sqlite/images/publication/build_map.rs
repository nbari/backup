use std::{
    fs::File,
    io::{BufReader, Read as _},
    os::unix::fs::FileExt as _,
    path::Path,
};

use anyhow::{Context as _, Result, ensure};

use super::super::mark::open_image;
use super::{
    plan::{PieceEvidence, Plan, Slot},
    staged::Staging,
};
use crate::format1::{
    page_map::{PAGE_SIZE, PageMap, PageRun, PieceRecord},
    piece,
    sign::BackupId,
};

pub(super) const PAGE: usize = PAGE_SIZE as usize;

pub(super) struct SealedMap {
    pub(super) map: PageMap,
    #[cfg(test)]
    pub(super) evictions: super::plan::Evictions,
}

pub(super) fn seal(
    path: &Path,
    (length, digest): (u64, blake3::Hash),
    content: Option<blake3::Hash>,
    previous: Option<(&PageMap, &[PieceEvidence])>,
    stage: &mut Staging,
    scratch: &Path,
    backup: &BackupId,
) -> Result<SealedMap> {
    ensure!(length.is_multiple_of(PAGE as u64), "Incomplete image page");
    let pages = u32::try_from(length / PAGE as u64)?;
    let (file, actual) = open_image(path)?;
    ensure!(actual == length, "Committed image length changed");
    let plan = match previous {
        Some((_, evidence)) => {
            let mut read = BufReader::new(&file);
            let mut page = [0; PAGE];
            let hashes = (0..pages).map(|_| {
                read.read_exact(&mut page)?;
                Ok(blake3::hash(&page))
            });
            Plan::select(pages, hashes, evidence)?
        }
        None => Plan::dense(pages)?,
    };
    let old = previous.map_or(&[][..], |(map, _)| map.pieces());
    #[cfg(test)]
    let evictions = plan.evictions;
    let (pieces, runs) = materialize(plan, old, &file, stage, scratch, backup)?;
    Ok(SealedMap {
        map: PageMap::new(pages, digest, content, pieces, runs)?,
        #[cfg(test)]
        evictions,
    })
}

fn materialize(
    plan: Plan,
    old: &[PieceRecord],
    file: &File,
    stage: &mut Staging,
    scratch: &Path,
    backup: &BackupId,
) -> Result<(Vec<PieceRecord>, Vec<PageRun>)> {
    let mut used = vec![false; plan.inherited];
    for reference in &plan.references {
        if let Some(used) = used.get_mut(reference.piece) {
            *used = true;
        }
    }
    let mut pieces = Vec::new();
    // Reserve before storing records so a growing allocation cannot strand keys.
    pieces.try_reserve_exact(used.iter().filter(|&&live| live).count() + plan.fresh.len())?;
    for (i, (used, old)) in used.into_iter().zip(old).enumerate() {
        if used {
            pieces.push((i, old.clone()));
        }
    }
    let mut body = Vec::new();
    for (i, positions) in plan.fresh.into_iter().enumerate() {
        body.resize(positions.len() * PAGE, 0);
        for (&position, slot) in positions.iter().zip(body.as_chunks_mut::<PAGE>().0) {
            file.read_exact_at(slot, u64::from(position) * PAGE as u64)?;
        }
        let (record, sealed) = piece::seal(&body, backup, scratch)?;
        stage.push(&record, &sealed)?;
        pieces.push((i + plan.inherited, record));
    }
    pieces.sort_unstable_by_key(|(_, record)| *record.hash().as_bytes());
    let mut indices = vec![None; plan.inherited + pieces.len()];
    let mut dictionary = Vec::with_capacity(pieces.len());
    // Copied, not moved: a record clears its key where it is dropped, not where
    // it was moved from.
    for (plan_index, record) in &pieces {
        *indices.get_mut(*plan_index).context("Missing plan index")? =
            Some(u32::try_from(dictionary.len())?);
        dictionary.push(record.clone());
    }
    Ok((dictionary, runs(plan.references, &indices)?))
}

fn runs(references: Vec<Slot>, indices: &[Option<u32>]) -> Result<Vec<PageRun>> {
    let mut runs: Vec<PageRun> = Vec::new();
    for slot in references {
        let piece = indices
            .get(slot.piece)
            .copied()
            .flatten()
            .context("Missing planned piece")?;
        if let Some(run) = runs.last_mut()
            && run.piece == piece
            && run.first_slot + run.pages == slot.slot
        {
            run.pages += 1;
        } else {
            runs.push(PageRun {
                piece,
                first_slot: slot.slot,
                pages: 1,
            });
        }
    }
    Ok(runs)
}
