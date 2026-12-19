//! Select pages to repack and combine selections without splitting a page.

use super::{Frozen, PAGE_SIZE, PIECE_PAGES, Piece, register_piece, seal_piece};
use crate::storage::{
    Namespace,
    spool::{Scratch, Spooled},
};
use anyhow::{Context as _, Result};
use rusqlite::{Connection, OptionalExtension as _, params};
use x25519_dalek::PublicKey;

pub(super) fn compact(db: &Connection, pages: u32) -> Result<()> {
    let fresh = pages.div_ceil(u32::from(PIECE_PAGES));
    db.execute_batch(
        "INSERT INTO Live SELECT plan, piece, count(*) FROM Map
         WHERE piece IS NOT NULL GROUP BY plan, piece;",
    )?;
    // Replacing a less-than-half-live piece removes more dead than live
    // slots. The remaining pieces and the densely selected pages fit 2x.
    db.execute(
        "WITH Large AS (
             SELECT plan FROM Live JOIN Pieces ON id = piece GROUP BY plan
             HAVING sum(pages - live) > ?1
         )
         DELETE FROM Live WHERE (plan, piece) IN (
             SELECT plan, piece FROM Live JOIN Pieces ON id = piece
             WHERE 2 * live < pages AND plan IN (SELECT plan FROM Large)
         )",
        [pages],
    )?;
    clear_evicted(db)?;
    group(db)?;
    let mut counts = db.prepare(
        "WITH Groups AS (
             SELECT batch_group, (count(*) + ?1 - 1) / ?1 AS pieces
             FROM Selected GROUP BY batch_group
         ), Counts AS (
             SELECT value AS plan, sum(pieces) AS added
             FROM Groups, json_each('[' || batch_group || ']') GROUP BY value
         ), Totals AS (
             SELECT plan, added FROM Counts
             UNION ALL SELECT plan, count(*) FROM Live GROUP BY plan
         )
         SELECT plan FROM Totals GROUP BY plan HAVING sum(added) > ?2",
    )?;
    let dense = counts
        .query_map(params![PIECE_PAGES, 2 * fresh], |row| row.get::<_, u32>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for plan in &dense {
        compact_count(db, *plan, pages, 2 * fresh)?;
    }
    if !dense.is_empty() {
        clear_evicted(db)?;
        group(db)?;
    }
    Ok(())
}

fn compact_count(db: &Connection, plan: u32, pages: u32, limit: u32) -> Result<()> {
    db.execute("INSERT INTO Dense VALUES (?1)", [plan])?;
    let (mut inherited, live): (u32, u32) = db.query_row(
        "SELECT count(*), coalesce(sum(live), 0) FROM Live WHERE plan = ?1",
        [plan],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut selected = pages - live;
    let mut candidates =
        db.prepare_cached("SELECT piece, live FROM Live WHERE plan = ?1 ORDER BY live, piece")?;
    let mut rows = candidates.query([plan])?;
    let mut evicted = 0;
    while inherited + selected.div_ceil(u32::from(PIECE_PAGES)) > limit {
        let row = rows.next()?.context("no inherited piece left to compact")?;
        selected += row.get::<_, u32>(1)?;
        inherited -= 1;
        evicted += 1;
    }
    drop(rows);
    db.execute(
        "DELETE FROM Live WHERE plan = ?1 AND piece IN
        (SELECT piece FROM Live WHERE plan = ?1 ORDER BY live, piece LIMIT ?2)",
        params![plan, evicted],
    )?;
    Ok(())
}

fn clear_evicted(db: &Connection) -> Result<()> {
    db.execute_batch(
        "UPDATE Map SET piece = NULL, slot = NULL WHERE piece IS NOT NULL AND
         NOT EXISTS (SELECT 1 FROM Live WHERE Live.plan = Map.plan AND Live.piece = Map.piece);",
    )?;
    Ok(())
}

fn group(db: &Connection) -> Result<()> {
    db.execute_batch(
        "DELETE FROM Selected;
         INSERT INTO Selected
             SELECT group_concat(plan ORDER BY plan), page FROM Map
             WHERE piece IS NULL AND plan NOT IN (SELECT plan FROM Dense)
             GROUP BY page;
         INSERT INTO Selected
             SELECT 'dense:' || plan, page FROM Map
             WHERE piece IS NULL AND plan IN (SELECT plan FROM Dense);",
    )?;
    Ok(())
}

pub(super) struct Stage<'a, F> {
    pub(super) frozen: &'a Frozen,
    pub(super) recipients: &'a [PublicKey],
    pub(super) namespace: &'a Namespace,
    pub(super) scratch: &'a Scratch,
    pub(super) keep: &'a mut F,
}

impl<F: FnMut(Piece, &Spooled) -> Result<()>> Stage<'_, F> {
    pub(super) fn seal(&mut self, db: &Connection) -> Result<()> {
        let mut query =
            db.prepare("SELECT batch_group, page FROM Selected ORDER BY batch_group, page")?;
        let mut rows = query.query([])?;
        let mut batch = Vec::with_capacity(usize::from(PIECE_PAGES));
        let mut group = String::new();
        let mut bytes = vec![0; usize::from(PIECE_PAGES) * PAGE_SIZE as usize];
        while let Some(row) = rows.next()? {
            let next: &str = row.get_ref(0)?.as_str()?;
            if !batch.is_empty() && (group != next || batch.len() == usize::from(PIECE_PAGES)) {
                self.batch(db, &group, &batch, &mut bytes)?;
                batch.clear();
            }
            if group != next {
                next.clone_into(&mut group);
            }
            batch.push(row.get(1)?);
        }
        if !batch.is_empty() {
            self.batch(db, &group, &batch, &mut bytes)?;
        }
        Ok(())
    }

    fn batch(
        &mut self,
        db: &Connection,
        group: &str,
        pages: &[u32],
        bytes: &mut [u8],
    ) -> Result<()> {
        // The slot sequence identifies an identical batch within this image.
        // Dense plans can share those batches even when their groups differ.
        let name: Vec<u8> = pages.iter().flat_map(|page| page.to_be_bytes()).collect();
        let piece = db
            .prepare_cached("SELECT piece FROM Batches WHERE pages = ?1")?
            .query_row([&name], |row| row.get::<_, i64>(0))
            .optional()?;
        let piece = if let Some(piece) = piece {
            piece
        } else {
            let bytes = bytes
                .get_mut(..pages.len() * PAGE_SIZE as usize)
                .context("piece too large")?;
            for (&page, dest) in pages
                .iter()
                .zip(bytes.as_chunks_mut::<{ PAGE_SIZE as usize }>().0)
            {
                self.frozen.load_page(page, dest)?;
            }
            let (piece, sealed) = seal_piece(bytes, self.recipients, self.namespace, self.scratch)?;
            (self.keep)(piece, &sealed)?;
            let id = register_piece(db, piece)?;
            db.prepare_cached("INSERT INTO Batches VALUES (?1, ?2)")?
                .execute(params![name, id])?;
            id
        };
        let mut set = db
            .prepare_cached("UPDATE Map SET piece = ?1, slot = ?2 WHERE plan = ?3 AND page = ?4")?;
        let mut live = db
            .prepare_cached("INSERT OR IGNORE INTO Live (plan, piece, live) VALUES (?1, ?2, ?3)")?;
        for plan in group.strip_prefix("dense:").unwrap_or(group).split(',') {
            let plan = plan.parse::<u32>()?;
            live.execute(params![plan, piece, u16::try_from(pages.len())?])?;
            for (slot, page) in pages.iter().enumerate() {
                set.execute(params![piece, u16::try_from(slot)?, plan, page])?;
            }
        }
        Ok(())
    }
}
