use super::*;
use crate::{
    engine::catalog_pages::manifest::Manifest,
    storage::{Generation, Namespace},
};
use std::{fs, path::Path};
use x25519_dalek::StaticSecret;

struct Fixture {
    dir: tempfile::TempDir,
    scratch: Scratch,
    secret: StaticSecret,
    public: PublicKey,
    namespace: Namespace,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::new(dir.path()).keeping_in_memory(0);
        let secret = StaticSecret::from([23; 32]);
        let public = PublicKey::from(&secret);
        let namespace = Namespace::of(&public);
        Ok(Self {
            dir,
            scratch,
            secret,
            public,
            namespace,
        })
    }

    fn at(&self, generation: u64) -> Result<ManifestAt<'_>> {
        Ok(ManifestAt {
            namespace: &self.namespace,
            destination: [13; 16],
            generation: Generation::new(generation)?,
        })
    }

    fn frozen(&self, path: &Path) -> Result<Frozen> {
        Frozen::hash(File::open(path)?, &self.scratch)
    }

    fn plan<'a>(
        &self,
        frozen: &'a Frozen,
        states: &[Option<&State>],
        kept: &mut Vec<Piece>,
    ) -> Result<Plans<'a>> {
        Plans::build(
            frozen,
            states,
            &[self.public],
            &self.namespace,
            &self.scratch,
            |piece, _| {
                kept.push(piece);
                Ok(())
            },
        )
    }

    fn finish(&self, plan: &Plans<'_>, index: usize, generation: u64) -> Result<(Manifest, State)> {
        self.finish_at(plan, index, self.at(generation)?)
    }

    fn finish_at(
        &self,
        plan: &Plans<'_>,
        index: usize,
        at: ManifestAt<'_>,
    ) -> Result<(Manifest, State)> {
        let SealedPlan {
            manifest: sealed,
            state,
            ..
        } = plan.finish(index, &[self.public], at, &self.scratch)?;
        Ok((
            Manifest::open(&sealed, sealed.digest(), &self.secret, at, &self.scratch)?,
            State::open(
                state.clone(),
                state.digest().hash,
                sealed.digest(),
                &self.scratch,
            )?,
        ))
    }
}

fn raw_image(path: &Path, pages: u32) -> Result<()> {
    let file = File::create_new(path)?;
    file.set_len(u64::from(pages) * u64::from(PAGE_SIZE))?;
    Ok(())
}

fn change(path: &Path, page: u32, value: u8) -> Result<()> {
    let file = fs::OpenOptions::new().write(true).open(path)?;
    file.write_all_at(&[value], u64::from(page) * u64::from(PAGE_SIZE))?;
    Ok(())
}

#[test]
fn unchanged_slots_and_identical_plans_share_pieces() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 1031)?;
    let initial = fx.frozen(&path)?;
    let mut pieces = Vec::new();
    let plans = fx.plan(&initial, &[None, None], &mut pieces)?;
    assert_eq!(pieces.len(), 2);
    let (_, first) = fx.finish(&plans, 0, 1)?;
    let sibling = ManifestAt {
        destination: [14; 16],
        ..fx.at(1)?
    };
    let (_, same) = fx.finish_at(&plans, 1, sibling)?;
    assert_ne!(first.digest(), same.digest());
    assert_eq!(
        first.pieces().collect::<Result<Vec<_>>>()?,
        same.pieces().collect::<Result<Vec<_>>>()?
    );
    assert!(
        first
            .pages()
            .zip(same.pages())
            .all(|(a, b)| a.ok() == b.ok())
    );
    pieces.clear();
    let plans = fx.plan(&initial, &[Some(&first), Some(&same)], &mut pieces)?;
    assert_eq!(plans.destinations, [0, 0]);
    assert_eq!(pieces, []);
    assert_eq!(
        fx.finish(&plans, 0, 3)?
            .0
            .pieces()
            .collect::<Result<Vec<_>>>()?,
        first.pieces().collect::<Result<Vec<_>>>()?
    );

    change(&path, 0, 91)?;
    let edited = fx.frozen(&path)?;
    let plans = fx.plan(&edited, &[Some(&first), Some(&same), None], &mut pieces)?;
    assert_eq!(plans.destinations, [0, 0, 2]);
    assert_eq!(pieces.iter().map(|piece| piece.pages).sum::<u16>(), 1031);
    let (edited_map, _) = fx.finish(&plans, 0, 4)?;
    let (fresh_map, _) = fx.finish(&plans, 2, 5)?;
    let shared = pieces
        .iter()
        .find(|piece| piece.pages == 1)
        .context("missing shared piece")?;
    assert!(
        edited_map
            .pieces()
            .collect::<Result<Vec<_>>>()?
            .contains(shared)
    );
    assert!(
        fresh_map
            .pieces()
            .collect::<Result<Vec<_>>>()?
            .contains(shared)
    );
    Ok(())
}

#[test]
fn count_compaction_rewrites_fully_live_small_pieces_below_the_byte_cap() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 1100)?;
    let initial = fx.frozen(&path)?;
    let mut kept = Vec::new();
    let (_, mut previous) = fx.finish(&fx.plan(&initial, &[None], &mut kept)?, 0, 1)?;
    for page in 0..4 {
        change(&path, page, 1)?;
        let frozen = fx.frozen(&path)?;
        kept.clear();
        let plans = fx.plan(&frozen, &[Some(&previous)], &mut kept)?;
        let (map, next) = fx.finish(&plans, 0, u64::from(page) + 2)?;
        assert!(map.pieces().len() <= 4);
        let expected = if page < 2 { 1 } else { 2 };
        assert_eq!(
            kept.as_slice().iter().map(|p| p.pages).sum::<u16>(),
            expected
        );
        assert!(
            map.pieces().try_fold(0, |sum, p| Ok::<_, anyhow::Error>(
                sum + u32::from(p?.pages)
            ))? <= 1104
        );
        previous = next;
    }
    Ok(())
}

#[test]
fn a_page_modified_after_hashing_cannot_be_sealed() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 20)?;
    let frozen = fx.frozen(&path)?;
    change(&path, 0, 1)?;
    let mut kept = Vec::new();
    let Err(err) = fx.plan(&frozen, &[None], &mut kept) else {
        anyhow::bail!("a modified snapshot was planned");
    };
    assert!(format!("{err:#}").contains("page 1 changed after hashing"));
    assert_eq!(kept, []);
    Ok(())
}

#[test]
fn byte_compaction_copies_live_slots_from_the_current_image() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 1024)?;
    let mut kept = Vec::new();
    let large = fx.frozen(&path)?;
    let (_, baseline) = fx.finish(&fx.plan(&large, &[None], &mut kept)?, 0, 1)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(100 * u64::from(PAGE_SIZE))?;
    change(&path, 0, 1)?;
    let small = fx.frozen(&path)?;
    kept.clear();
    let (map, _) = fx.finish(&fx.plan(&small, &[Some(&baseline)], &mut kept)?, 0, 2)?;
    assert_eq!(kept.iter().map(|piece| piece.pages).sum::<u16>(), 100);
    assert_eq!(map.pieces().collect::<Result<Vec<_>>>()?, kept);
    assert_eq!(map.image(), small.image);

    // Page 100 would have been reused if the byte cap had left it in its
    // original piece. A change during the two passes must stop the plan.
    change(&path, 99, 1)?;
    kept.clear();
    let Err(err) = fx.plan(&small, &[Some(&baseline)], &mut kept) else {
        anyhow::bail!("a modified compaction page was planned");
    };
    assert!(format!("{err:#}").contains("page 100 changed after hashing"));
    assert_eq!(kept, []);
    Ok(())
}

#[test]
fn sqlite_freelist_reuse_keeps_unchanged_physical_slots() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("sqlite");
    let edit = |sql: &str| -> Result<(Frozen, u32)> {
        let db = Connection::open(&path)?;
        db.execute_batch(sql)?;
        let free = db.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
        db.close().map_err(|(_, err)| err)?;
        Ok((fx.frozen(&path)?, free))
    };
    let (initial, _) = edit(
        "PRAGMA page_size = 4096; PRAGMA auto_vacuum = NONE;
         CREATE TABLE Files (id INTEGER PRIMARY KEY, contents BLOB);
         WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM seq WHERE x < 400)
         INSERT INTO Files SELECT x, zeroblob(1600) FROM seq;",
    )?;
    let mut kept = Vec::new();
    let (_, first) = fx.finish(&fx.plan(&initial, &[None], &mut kept)?, 0, 1)?;
    let (freed, free) = edit("DELETE FROM Files WHERE id <= 200;")?;
    assert_eq!(freed.image.pages, initial.image.pages);
    let (_, second) = fx.finish(&fx.plan(&freed, &[Some(&first)], &mut kept)?, 0, 2)?;
    let (reused, free_after) = edit(
        "WITH RECURSIVE seq(x) AS (VALUES(401) UNION ALL SELECT x + 1 FROM seq WHERE x < 540)
         INSERT INTO Files SELECT x, zeroblob(1600) FROM seq;",
    )?;
    assert!(free_after < free);
    assert_eq!(reused.image.pages, initial.image.pages);
    kept.clear();
    let (_, third) = fx.finish(&fx.plan(&reused, &[Some(&second)], &mut kept)?, 0, 3)?;
    let copied = reused
        .hashes()
        .zip(freed.hashes())
        .try_fold(0, |count, (now, before)| {
            Ok::<_, anyhow::Error>(count + u16::from(now? != before?))
        })?;
    assert!(copied > 0 && u32::from(copied) < reused.image.pages);
    let packed = kept.iter().map(|piece| piece.pages).sum::<u16>();
    assert!(packed >= copied && u32::from(packed) < reused.image.pages);
    let reused_pieces = third.pieces().collect::<Result<Vec<_>>>()?;
    assert!(
        second
            .pieces()
            .collect::<Result<Vec<_>>>()?
            .iter()
            .any(|piece| reused_pieces.contains(piece))
    );
    for (hash, page) in reused.hashes().zip(third.pages()) {
        assert_eq!(hash?, page?.hash);
    }
    Ok(())
}

#[test]
fn truncated_slots_are_fresh_when_the_image_regrows() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 1024)?;
    let mut kept = Vec::new();
    let large = fx.frozen(&path)?;
    let (_, baseline) = fx.finish(&fx.plan(&large, &[None], &mut kept)?, 0, 1)?;
    let file = fs::OpenOptions::new().write(true).open(&path)?;
    file.set_len(100 * u64::from(PAGE_SIZE))?;
    let small = fx.frozen(&path)?;
    let (_, truncated) = fx.finish(&fx.plan(&small, &[Some(&baseline)], &mut kept)?, 0, 2)?;
    file.set_len(150 * u64::from(PAGE_SIZE))?;
    let grown = fx.frozen(&path)?;
    kept.clear();
    let (map, _) = fx.finish(&fx.plan(&grown, &[Some(&truncated)], &mut kept)?, 0, 3)?;
    assert_eq!(map.image().pages, 150);
    assert_eq!(kept.iter().map(|piece| piece.pages).sum::<u16>(), 50);
    assert_ne!(map.image().digest, large.image.digest);
    Ok(())
}

#[test]
fn count_compaction_also_runs_when_no_retained_slot_changed() -> Result<()> {
    let fx = Fixture::new()?;
    let path = fx.dir.path().join("image");
    raw_image(&path, 1100)?;
    let mut kept = Vec::new();
    let large = fx.frozen(&path)?;
    let (_, mut previous) = fx.finish(&fx.plan(&large, &[None], &mut kept)?, 0, 1)?;
    for page in 0..2 {
        change(&path, page, 1)?;
        let edited = fx.frozen(&path)?;
        (_, previous) = fx.finish(
            &fx.plan(&edited, &[Some(&previous)], &mut kept)?,
            0,
            u64::from(page) + 2,
        )?;
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(u64::from(PIECE_PAGES) * u64::from(PAGE_SIZE))?;
    let truncated = fx.frozen(&path)?;
    kept.clear();
    let (map, _) = fx.finish(&fx.plan(&truncated, &[Some(&previous)], &mut kept)?, 0, 4)?;
    assert_eq!(map.pieces().len(), 2);
    assert_eq!(kept.iter().map(|piece| piece.pages).sum::<u16>(), 2);
    Ok(())
}
