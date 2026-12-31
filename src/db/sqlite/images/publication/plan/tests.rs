use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};

use super::*;

fn hash(id: u16) -> blake3::Hash {
    blake3::hash(&id.to_be_bytes())
}

fn evidence(ids: impl IntoIterator<Item = u16>) -> PieceEvidence {
    ids.into_iter().map(|id| Some(hash(id))).collect()
}

#[test]
fn slot_alias() -> Result<()> {
    let old = [evidence(0..256), evidence(256..512)];
    let mut ids = vec![0; 296];
    ids.extend([1, 0, 256, 257]);
    let plan = Plan::select(300, ids.iter().copied().map(|id| Ok(hash(id))), &old)?;
    assert_eq!(plan.fresh, [] as [Vec<u32>; 0]);
    assert_eq!(
        plan.references
            .iter()
            .filter(|slot| slot.piece == 0 && slot.slot == 0)
            .count(),
        297
    );
    assert_eq!(
        plan.references
            .iter()
            .copied()
            .collect::<HashSet<_>>()
            .len(),
        4
    );

    // Only the slot budget fails. Repack the piece with one distinct live
    // slot, even though it has more output references than the other piece.
    let mut ids = vec![0; 138];
    ids.extend([256, 257]);
    let plan = Plan::select(140, ids.iter().copied().map(|id| Ok(hash(id))), &old)?;
    assert_eq!(plan.fresh, [vec![0]]);
    assert_eq!(plan.references.iter().filter(|s| s.piece == 1).count(), 2);

    // Only the dictionary record count fails here.
    let old: Vec<_> = (0..90).map(|id| evidence([id])).collect();
    let plan = Plan::select(90, (0..90).map(|id| Ok(hash(id))), &old)?;
    assert_eq!(plan.fresh, [(0..25).collect::<Vec<_>>()]);
    assert_eq!(plan.references.iter().filter(|s| s.piece < 90).count(), 65);

    assert!(Plan::dense(0).is_err());
    assert!(Plan::dense(MAX_PAGES + 1).is_err());
    let plan = Plan::dense(257)?;
    assert_eq!(
        plan.fresh.iter().map(Vec::len).collect::<Vec<_>>(),
        [256, 1]
    );
    Ok(())
}

#[test]
fn matches_simple_planner_model() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(132);
    for _ in 0..250 {
        let original: Vec<Vec<u16>> = (0..rng.random_range(0..95))
            .map(|_| {
                (0..rng.random_range(1..=256))
                    .map(|_| rng.random_range(0..512))
                    .collect()
            })
            .collect();
        let old: Vec<_> = original
            .iter()
            .map(|ids| evidence(ids.iter().copied()))
            .collect();
        let ids: Vec<_> = (0..rng.random_range(1..=600))
            .map(|_| rng.random_range(0..640))
            .collect();
        let plan = Plan::select(
            u32::try_from(ids.len())?,
            ids.iter().copied().map(|id| Ok(hash(id))),
            &old,
        )?;
        let mut live: Vec<HashSet<_>> = vec![HashSet::new(); original.len()];
        let mut assigned = Vec::new();
        for id in &ids {
            let slot = original.iter().enumerate().find_map(|(piece, slots)| {
                slots
                    .iter()
                    .position(|stored| stored == id)
                    .map(|slot| (piece, slot))
            });
            if let Some((piece, slot)) = slot {
                live.get_mut(piece)
                    .context("Missing model piece")?
                    .insert(slot);
            }
            assigned.push(slot);
        }
        let expected = retained_by_model(&ids, &assigned, &live, &original);
        let actual: HashSet<_> = plan
            .references
            .iter()
            .filter(|slot| slot.piece < plan.inherited)
            .map(|slot| slot.piece)
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(plan.references.len(), ids.len());
        for (i, slot) in plan.references.iter().enumerate() {
            let resolved = if slot.piece < plan.inherited {
                original
                    .get(slot.piece)
                    .and_then(|piece| piece.get(usize::from(slot.slot)))
            } else {
                plan.fresh
                    .get(slot.piece - plan.inherited)
                    .and_then(|p| p.get(usize::from(slot.slot)))
                    .and_then(|position| ids.get(*position as usize))
            };
            assert_eq!(resolved, ids.get(i));
        }
    }
    Ok(())
}

fn retained_by_model(
    ids: &[u16],
    assigned: &[Option<(usize, usize)>],
    live: &[HashSet<usize>],
    original: &[Vec<u16>],
) -> HashSet<usize> {
    let mut kept: HashSet<_> = live
        .iter()
        .enumerate()
        .filter(|(_, slots)| !slots.is_empty())
        .map(|(piece, _)| piece)
        .collect();
    loop {
        let new: HashSet<_> = ids
            .iter()
            .zip(assigned)
            .filter(|(_, slot)| slot.is_none_or(|(piece, _)| !kept.contains(&piece)))
            .map(|(id, _)| *id)
            .collect();
        let stored: usize = original
            .iter()
            .enumerate()
            .filter(|(i, _)| kept.contains(i))
            .map(|(_, piece)| piece.len())
            .sum();
        let dense = ids.len().div_ceil(256);
        if kept.len() + new.len().div_ceil(256) <= ids.len().min(2 * dense + 64)
            && stored + new.len() <= 2 * ids.len()
        {
            return kept;
        }
        let Some((next, _)) = live
            .iter()
            .enumerate()
            .filter(|(i, _)| kept.contains(i))
            .min_by_key(|(i, slots)| (slots.len(), *i))
        else {
            return kept;
        };
        kept.remove(&next);
    }
}

#[test]
fn piece_limit_keeps_exactly_the_bound_and_evicts_one_past_it() -> Result<()> {
    for old_pieces in [65_u16, 66] {
        let old: Vec<_> = (0..old_pieces).map(|id| evidence([id])).collect();
        let plan = Plan::select(90, (0..90).map(|id| Ok(hash(id))), &old)?;
        assert_eq!(plan.evictions.total, usize::from(old_pieces - 65));
        assert_eq!(plan.evictions.slots, 0);
        assert_eq!(plan.fresh.len(), 1);
        assert_eq!(
            plan.references
                .iter()
                .filter(|s| s.piece < old.len())
                .count(),
            65
        );
    }
    Ok(())
}

#[test]
fn slot_limit_keeps_exactly_the_bound_and_evicts_one_past_it() -> Result<()> {
    for slots in [280_u16, 281] {
        let old = [evidence(0..256), evidence(256..slots)];
        let ids = std::iter::repeat_n(0, 139).chain([256]);
        let plan = Plan::select(140, ids.map(|id| Ok(hash(id))), &old)?;
        assert_eq!(plan.evictions.total, usize::from(slots - 280));
        assert_eq!(plan.evictions.pieces, 0);
        assert_eq!(plan.fresh.len(), usize::from(slots - 280));
        assert!(plan.references.iter().any(|s| s.piece == 1));
    }
    Ok(())
}
