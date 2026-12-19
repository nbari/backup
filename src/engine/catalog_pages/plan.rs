//! Compare a frozen image with distinct credited maps and stage its new pieces.

mod selection;
#[cfg(test)]
mod tests;

use super::{
    ManifestAt, PAGE_SIZE, PIECE_PAGES, Piece, array,
    manifest::{Image, Run, seal_mapped_manifest},
    reader, seal_piece,
    send_list::PieceList,
    state::{self, Page, State},
    work::Work,
};
use crate::{
    storage::spool::{Scratch, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, params};
use std::{
    fs::File,
    io::{BufReader, BufWriter, Read as _, Write as _},
    os::unix::fs::FileExt as _,
};
use x25519_dalek::PublicKey;

const SCHEMA: &str = "
    CREATE TABLE Pieces (
        id INTEGER PRIMARY KEY,
        hash BLOB NOT NULL UNIQUE,
        len INTEGER NOT NULL,
        pages INTEGER NOT NULL
    );
    CREATE TABLE Map (
        plan INTEGER NOT NULL,
        page INTEGER NOT NULL,
        piece INTEGER,
        slot INTEGER,
        PRIMARY KEY (plan, page)
    ) WITHOUT ROWID;
    CREATE TABLE Live (
        plan INTEGER NOT NULL,
        piece INTEGER NOT NULL,
        live INTEGER NOT NULL,
        PRIMARY KEY (plan, piece)
    ) WITHOUT ROWID;
    CREATE TABLE Ordinals (
        plan INTEGER NOT NULL,
        piece INTEGER NOT NULL,
        ordinal INTEGER NOT NULL,
        PRIMARY KEY (plan, piece),
        UNIQUE (plan, ordinal)
    ) WITHOUT ROWID;
    CREATE TABLE Dense (plan INTEGER PRIMARY KEY);
    CREATE TABLE Selected (
        batch_group TEXT NOT NULL,
        page INTEGER NOT NULL,
        PRIMARY KEY (batch_group, page)
    ) WITHOUT ROWID;
    CREATE TABLE Batches (
        pages BLOB PRIMARY KEY,
        piece INTEGER NOT NULL
    ) WITHOUT ROWID;";

pub(crate) struct Frozen {
    file: File,
    image: Image,
    hashes: Spooled,
}

impl Frozen {
    /// The SQLite backup connection is closed before the caller opens this file.
    pub(crate) fn hash(file: File, scratch: &Scratch) -> Result<Self> {
        let len = file.metadata()?.len();
        ensure!(
            len.is_multiple_of(u64::from(PAGE_SIZE)),
            "partial catalog page"
        );
        let mut image = Image {
            pages: u32::try_from(len / u64::from(PAGE_SIZE))?,
            digest: [0; 32],
        };
        image.check()?;
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut whole = blake3::Hasher::new();
        let mut hashes = BufWriter::new(scratch.bounded_spool(0));
        let mut page = [0; PAGE_SIZE as usize];
        for _ in 0..image.pages {
            reader.read_exact(&mut page)?;
            whole.update(&page);
            hashes.write_all(blake3::hash(&page).as_bytes())?;
        }
        ensure!(
            reader.read(&mut [0])? == 0,
            "catalog image grew while hashing"
        );
        image.digest = *whole.finalize().as_bytes();
        let hashes = hashes
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .finish();
        Ok(Self {
            file: reader.into_inner(),
            image,
            hashes,
        })
    }

    fn hashes(&self) -> impl Iterator<Item = Result<[u8; 32]>> + '_ {
        let mut hashes = reader(&self.hashes, 0);
        (0..self.image.pages).map(move |_| Ok(array(&mut hashes)?))
    }

    fn load_page(&self, page: u32, bytes: &mut [u8]) -> Result<()> {
        let mut expected = [0; 32];
        super::Reader {
            blob: &self.hashes,
            offset: u64::from(page) * 32,
        }
        .read_exact(&mut expected)?;
        self.file
            .read_exact_at(bytes, u64::from(page) * u64::from(PAGE_SIZE))?;
        ensure!(
            blake3::hash(bytes).as_bytes() == &expected,
            "catalog snapshot page {} changed after hashing",
            page + 1
        );
        Ok(())
    }
}

pub(crate) struct Plans<'a> {
    frozen: &'a Frozen,
    work: Work,
    destinations: Vec<u32>,
}

pub(crate) struct SealedPlan {
    pub(crate) manifest: Spooled,
    pub(crate) state: Spooled,
    pub(in crate::engine) pieces: PieceList,
}

impl<'a> Plans<'a> {
    /// A missing usable baseline selects a fresh plan. Destinations with the
    /// same anchored state use the same plan.
    /// Keep only the sealed piece bytes here. Installable manifests and heads
    /// are available only after every selected page has passed its hash check.
    pub(crate) fn build(
        frozen: &'a Frozen,
        baselines: &[Option<&State>],
        recipients: &[PublicKey],
        namespace: &crate::storage::Namespace,
        scratch: &Scratch,
        mut keep: impl FnMut(Piece, &Spooled) -> Result<()>,
    ) -> Result<Self> {
        let mut work = Work::new(scratch.directory(), SCHEMA)?;
        let db = work.db.transaction()?;
        let mut distinct = std::collections::BTreeMap::new();
        let mut plans = Vec::with_capacity(baselines.len());
        for (plan, baseline) in baselines.iter().copied().enumerate() {
            let plan = u32::try_from(plan)?;
            let plan = match distinct.entry(baseline.map(State::map_digest)) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    merge(&db, plan, frozen, baseline, scratch)?;
                    *entry.insert(plan)
                }
            };
            plans.push(plan);
        }
        selection::compact(&db, frozen.image.pages)?;
        let mut stage = selection::Stage {
            frozen,
            recipients,
            namespace,
            scratch,
            keep: &mut keep,
        };
        stage.seal(&db)?;
        db.execute_batch(
            "INSERT INTO Ordinals
             SELECT plan, piece, row_number() OVER (PARTITION BY plan ORDER BY hash) - 1
             FROM Live JOIN Pieces ON id = piece;",
        )?;
        db.commit()?;
        Ok(Self {
            frozen,
            work,
            destinations: plans,
        })
    }

    pub(crate) fn image(&self) -> Image {
        self.frozen.image
    }

    pub(crate) fn plan_for(&self, destination: usize) -> Result<u32> {
        self.destinations
            .get(destination)
            .copied()
            .context("unknown catalog page plan")
    }

    /// The destination-bound manifest and the matching local state.
    pub(crate) fn finish(
        &self,
        plan: usize,
        recipients: &[PublicKey],
        at: ManifestAt<'_>,
        scratch: &Scratch,
    ) -> Result<SealedPlan> {
        let plan = self.plan_for(plan)?;
        let db = &self.work.db;
        let pieces = dictionary(db, plan, scratch)?;
        let mut stmt = db.prepare_cached(
            "SELECT o.ordinal, m.slot FROM Map m
             LEFT JOIN Ordinals o ON o.plan = m.plan AND o.piece = m.piece
             WHERE m.plan = ?1 ORDER BY m.page",
        )?;
        let locations = stmt.query_map([plan], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let (run_count, runs) = runs(locations.map(|location| Ok(location?)), scratch)?;
        let mut input = reader(&runs, 0);
        let manifest = seal_mapped_manifest(
            self.image(),
            pieces.dictionary(),
            run_count,
            (0..run_count).map(move |_| Run::read(&mut input)),
            recipients,
            at,
            scratch,
        )?;
        let state = self.encode_state(manifest.digest(), &pieces, &runs, scratch)?;
        Ok(SealedPlan {
            manifest,
            state,
            pieces,
        })
    }

    fn encode_state(
        &self,
        manifest: BlobDigest,
        pieces: &PieceList,
        runs: &Spooled,
        scratch: &Scratch,
    ) -> Result<Spooled> {
        let mut input = reader(runs, 0);
        let mut run = Run {
            piece: 0,
            slot: 0,
            count: 0,
        };
        let mut bytes = BufWriter::new(scratch.bounded_spool(0));
        state::encode_mapped(
            &mut bytes,
            manifest,
            self.image().pages,
            pieces.dictionary(),
            self.frozen.hashes().map(|hash| {
                if run.count == 0 {
                    run = Run::read(&mut input)?;
                }
                let page = Page {
                    hash: hash?,
                    piece: run.piece,
                    slot: run.slot,
                };
                run.slot += 1;
                run.count -= 1;
                Ok(page)
            }),
        )?;
        Ok(bytes
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .finish())
    }
}

fn dictionary(db: &Connection, plan: u32, scratch: &Scratch) -> Result<PieceList> {
    let mut stmt = db.prepare_cached(
        "SELECT p.hash, p.len, p.pages FROM Ordinals o
         JOIN Pieces p ON p.id = o.piece WHERE o.plan = ?1 ORDER BY o.ordinal",
    )?;
    let rows = stmt.query_map([plan], |row| {
        Ok(Piece {
            sealed: BlobDigest {
                hash: row.get(0)?,
                len: u64::from(row.get::<_, u32>(1)?),
            },
            pages: row.get(2)?,
        })
    })?;
    PieceList::write(rows.map(|row| Ok(row?)), scratch)
}

fn runs(
    locations: impl Iterator<Item = Result<(u32, u16)>>,
    scratch: &Scratch,
) -> Result<(u32, Spooled)> {
    let mut out = BufWriter::new(scratch.bounded_spool(0));
    let mut previous: Option<Run> = None;
    let mut count = 0;
    for location in locations {
        let (piece, slot) = location?;
        if let Some(run) = &mut previous
            && run.piece == piece
            && run.slot + run.count == slot
        {
            run.count += 1;
            continue;
        }
        if let Some(run) = previous.replace(Run {
            piece,
            slot,
            count: 1,
        }) {
            run.write(&mut out)?;
            count += 1;
        }
    }
    if let Some(run) = previous {
        run.write(&mut out)?;
        count += 1;
    }
    Ok((
        count,
        out.into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .finish(),
    ))
}

fn merge(
    db: &Connection,
    plan: u32,
    frozen: &Frozen,
    baseline: Option<&State>,
    scratch: &Scratch,
) -> Result<()> {
    let mut ids = BufWriter::new(scratch.bounded_spool(8 * 1024));
    for piece in baseline.into_iter().flat_map(State::pieces) {
        ids.write_all(&register_piece(db, piece?)?.to_be_bytes())?;
    }
    let ids = ids
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)?
        .finish();
    let mut last = None;
    let mut old = baseline.into_iter().flat_map(State::pages);
    let mut insert = db.prepare_cached("INSERT INTO Map VALUES (?1, ?2, ?3, ?4)")?;
    for (page, hash) in frozen.hashes().enumerate() {
        let hash = hash?;
        let (piece, slot) = if let Some(prior) = old.next().transpose()?
            && prior.hash == hash
        {
            let id = piece_id(&ids, &mut last, prior.piece)?;
            (Some(id), Some(prior.slot))
        } else {
            (None, None)
        };
        insert.execute(params![plan, u32::try_from(page)?, piece, slot])?;
    }
    Ok(())
}

fn piece_id(ids: &Spooled, last: &mut Option<(u32, i64)>, index: u32) -> Result<i64> {
    if let Some((prior, id)) = *last
        && prior == index
    {
        return Ok(id);
    }
    let bytes = array(&mut super::Reader {
        blob: ids,
        offset: u64::from(index) * 8,
    })?;
    let id = i64::from_be_bytes(bytes);
    *last = Some((index, id));
    Ok(id)
}

fn register_piece(db: &Connection, piece: Piece) -> Result<i64> {
    let len = i64::try_from(piece.sealed.len)?;
    db.prepare_cached(
        "INSERT INTO Pieces (hash, len, pages) VALUES (?1, ?2, ?3)
        ON CONFLICT(hash) DO NOTHING",
    )?
    .execute(params![piece.sealed.hash, len, piece.pages])?;
    Ok(db
        .prepare_cached("SELECT id FROM Pieces WHERE hash = ?1 AND len = ?2 AND pages = ?3")?
        .query_row(params![piece.sealed.hash, len, piece.pages], |row| {
            row.get(0)
        })?)
}
