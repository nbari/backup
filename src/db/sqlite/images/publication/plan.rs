use std::collections::{HashMap, HashSet};

use anyhow::{Context as _, Result, ensure};

use crate::format1::page_map::{MAX_PAGES, MAX_PIECE_PAGES, max_pieces};

const SLOTS: usize = MAX_PIECE_PAGES as usize;

pub(super) type PieceEvidence = Vec<Option<blake3::Hash>>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Slot {
    pub(super) piece: usize,
    pub(super) slot: u16,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Origin {
    Old(Slot),
    New(u32),
}

pub(super) struct Plan {
    pub(super) inherited: usize,
    pub(super) fresh: Vec<Vec<u32>>,
    pub(super) references: Vec<Slot>,
    #[cfg(test)]
    pub(super) evictions: Evictions,
}

impl Plan {
    pub(super) fn dense(pages: u32) -> Result<Self> {
        check_pages(pages)?;
        let mut plan = Self {
            inherited: 0,
            fresh: Vec::new(),
            references: Vec::new(),
            #[cfg(test)]
            evictions: Evictions::default(),
        };
        for position in 0..pages {
            plan.references.push(place(&mut plan.fresh, position)?);
        }
        Ok(plan)
    }

    pub(super) fn select(
        pages: u32,
        hashes: impl Iterator<Item = Result<blake3::Hash>>,
        old: &[PieceEvidence],
    ) -> Result<Self> {
        check_pages(pages)?;
        let mut by_hash = HashMap::new();
        for (piece, slots) in old.iter().enumerate() {
            for (slot, page) in slots.iter().enumerate() {
                if let Some(page) = page {
                    by_hash.entry(*page).or_insert(Origin::Old(Slot {
                        piece,
                        slot: u16::try_from(slot)?,
                    }));
                }
            }
        }
        let mut live = HashSet::new();
        let mut origins = Vec::new();
        let mut new_slots = 0;
        for (position, hash) in (0..pages).zip(hashes) {
            let origin = *by_hash.entry(hash?).or_insert_with(|| {
                new_slots += 1;
                Origin::New(position)
            });
            origins.push(origin);
            if let Origin::Old(slot) = origin {
                live.insert(slot);
            }
        }
        ensure!(origins.len() == pages as usize, "Missing image pages");
        let mut kept = vec![0_usize; old.len()];
        for slot in live {
            *kept
                .get_mut(slot.piece)
                .context("Unknown inherited piece")? += 1;
        }
        #[cfg(test)]
        let mut evictions = Evictions::default();
        evict(
            pages,
            old,
            new_slots,
            &mut kept,
            #[cfg(test)]
            &mut evictions,
        );
        let plan = Self::regroup(
            origins,
            &kept,
            #[cfg(test)]
            evictions,
        )?;
        let inherited = old.iter().zip(&kept).filter(|(_, live)| **live != 0);
        let (pieces, slots) = inherited.fold((plan.fresh.len(), 0), |(m, n), (piece, _)| {
            (m + 1, n + piece.len())
        });
        let slots = slots + plan.fresh.iter().map(Vec::len).sum::<usize>();
        ensure!(
            within(pages, pieces, slots),
            "Regrouped page plan exceeds its bounds"
        );
        Ok(plan)
    }

    fn regroup(
        origins: Vec<Origin>,
        kept: &[usize],
        #[cfg(test)] evictions: Evictions,
    ) -> Result<Self> {
        let mut fresh = Vec::new();
        let mut moved = HashMap::new();
        let mut references = Vec::with_capacity(origins.len());
        for (position, origin) in origins.into_iter().enumerate() {
            let slot = match origin {
                Origin::Old(slot) if kept.get(slot.piece).is_some_and(|&n| n != 0) => slot,
                _ => match moved.entry(origin) {
                    std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let mut slot = place(&mut fresh, u32::try_from(position)?)?;
                        slot.piece += kept.len();
                        *entry.insert(slot)
                    }
                },
            };
            references.push(slot);
        }
        Ok(Self {
            inherited: kept.len(),
            fresh,
            references,
            #[cfg(test)]
            evictions,
        })
    }
}

fn check_pages(pages: u32) -> Result<()> {
    ensure!(
        (1..=MAX_PAGES).contains(&pages),
        "Image page count is out of bounds"
    );
    Ok(())
}

fn place(pieces: &mut Vec<Vec<u32>>, position: u32) -> Result<Slot> {
    if pieces.last().is_none_or(|piece| piece.len() == SLOTS) {
        pieces.push(Vec::with_capacity(SLOTS));
    }
    let piece = pieces.len() - 1;
    let slots = pieces.last_mut().context("Missing fresh piece")?;
    let slot = u16::try_from(slots.len())?;
    slots.push(position);
    Ok(Slot { piece, slot })
}

fn within(pages: u32, pieces: usize, slots: usize) -> bool {
    pieces != 0 && exceeded(pages, pieces, slots) == (false, false)
}

fn exceeded(pages: u32, pieces: usize, slots: usize) -> (bool, bool) {
    (
        pieces > max_pieces(pages) as usize,
        slots as u64 > 2 * u64::from(pages),
    )
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(in crate::db::sqlite::images) struct Evictions {
    pub(in crate::db::sqlite::images) pieces: usize,
    pub(in crate::db::sqlite::images) slots: usize,
    pub(in crate::db::sqlite::images) total: usize,
}

fn evict(
    pages: u32,
    old: &[PieceEvidence],
    mut fresh: usize,
    kept: &mut [usize],
    #[cfg(test)] evictions: &mut Evictions,
) {
    let mut order: Vec<_> = kept
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, n)| n != 0)
        .collect();
    let mut pieces = order.len();
    let mut slots: usize = order
        .iter()
        .filter_map(|&(i, _)| old.get(i))
        .map(Vec::len)
        .sum();
    let mut over = exceeded(pages, pieces + fresh.div_ceil(SLOTS), slots + fresh);
    if over == (false, false) {
        return;
    }
    order.sort_unstable_by_key(|&(index, live)| (live, index));
    for (index, live) in order {
        if let Some((piece, keep)) = old.get(index).zip(kept.get_mut(index)) {
            *keep = 0;
            pieces -= 1;
            slots -= piece.len();
            fresh += live;
            #[cfg(test)]
            {
                evictions.pieces += usize::from(over.0);
                evictions.slots += usize::from(over.1);
                evictions.total += 1;
            }
        }
        over = exceeded(pages, pieces + fresh.div_ceil(SLOTS), slots + fresh);
        if over == (false, false) {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
