//! Compare a frozen image with distinct credited maps and stage its new pieces.

mod selection;
#[cfg(test)]
mod tests;

use super::{
    ManifestAt, PAGE_SIZE, PIECE_PAGES, Piece, array,
    manifest::{Image, Run, seal_manifest},
    reader, seal_piece,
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
    pub(crate) pieces: Vec<Piece>,
}

impl<'a> Plans<'a> {
    /// A missing usable baseline selects a fresh plan. Destinations with the
    /// same anchored state use the same plan.
    /// Keep only the sealed piece bytes here. Installable manifests and heads
    /// are available only after every selected page has passed its hash check.
    pub(crate) fn build(
        frozen: &'a Frozen,
        baselines: &[Option<&State>],
        recipient: &PublicKey,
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
                    merge(&db, plan, frozen, baseline)?;
                    *entry.insert(plan)
                }
            };
            plans.push(plan);
        }
        selection::compact(&db, frozen.image.pages)?;
        let mut stage = selection::Stage {
            frozen,
            recipient,
            namespace,
            scratch,
            keep: &mut keep,
        };
        stage.seal(&db)?;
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
        recipient: &PublicKey,
        at: ManifestAt<'_>,
        scratch: &Scratch,
    ) -> Result<SealedPlan> {
        let plan = self.plan_for(plan)?;
        let db = &self.work.db;
        let piece_ids = db
            .prepare(
                "SELECT p.id, p.hash, p.len, p.pages FROM Pieces p
             WHERE p.id IN (SELECT DISTINCT piece FROM Map WHERE plan = ?1)
             ORDER BY p.hash",
            )?
            .query_map([plan], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    Piece {
                        sealed: BlobDigest {
                            hash: row.get(1)?,
                            len: u64::from(row.get::<_, u32>(2)?),
                        },
                        pages: row.get(3)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut indices = std::collections::BTreeMap::new();
        let mut pieces = Vec::with_capacity(piece_ids.len());
        for (id, piece) in piece_ids {
            indices.insert(id, u32::try_from(pieces.len())?);
            pieces.push(piece);
        }
        let mapping = || -> Result<_> {
            Ok(db.prepare_cached("SELECT piece, slot FROM Map WHERE plan = ?1 ORDER BY page")?)
        };
        let mut stmt = mapping()?;
        let mut rows = stmt.query([plan])?;
        let locations = std::iter::from_fn(|| location(&mut rows, &indices).transpose());
        let (run_count, runs) = runs(locations, scratch)?;
        let mut input = reader(&runs, 0);
        let manifest = seal_manifest(
            self.image(),
            &pieces,
            run_count,
            (0..run_count).map(move |_| Run::read(&mut input)),
            recipient,
            at,
            scratch,
        )?;
        let mut stmt = mapping()?;
        let mut rows = stmt.query([plan])?;
        let mut bytes = BufWriter::new(scratch.bounded_spool(0));
        state::encode(
            &mut bytes,
            manifest.digest(),
            self.image().pages,
            &pieces,
            self.frozen.hashes().map(|hash| {
                let (piece, slot) =
                    location(&mut rows, &indices)?.context("missing page location")?;
                Ok(Page {
                    hash: hash?,
                    piece,
                    slot,
                })
            }),
        )?;
        let bytes = bytes
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .finish();
        Ok(SealedPlan {
            manifest,
            state: bytes,
            pieces,
        })
    }
}

fn location(
    rows: &mut rusqlite::Rows<'_>,
    indices: &std::collections::BTreeMap<i64, u32>,
) -> Result<Option<(u32, u16)>> {
    rows.next()?
        .map(|row| {
            let index = *indices
                .get(&row.get(0)?)
                .context("unknown piece in page map")?;
            Ok((index, row.get(1)?))
        })
        .transpose()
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

fn merge(db: &Connection, plan: u32, frozen: &Frozen, baseline: Option<&State>) -> Result<()> {
    let pieces = baseline
        .map_or(&[][..], State::pieces)
        .iter()
        .map(|piece| register_piece(db, *piece))
        .collect::<Result<Vec<_>>>()?;
    let mut old = baseline.map(State::pages).into_iter().flatten();
    let mut insert = db.prepare_cached("INSERT INTO Map VALUES (?1, ?2, ?3, ?4)")?;
    for (page, hash) in frozen.hashes().enumerate() {
        let hash = hash?;
        let (piece, slot) = if let Some(prior) = old.next().transpose()?
            && prior.hash == hash
        {
            (
                pieces.get(usize::try_from(prior.piece)?).copied(),
                Some(prior.slot),
            )
        } else {
            (None, None)
        };
        insert.execute(params![plan, u32::try_from(page)?, piece, slot])?;
    }
    Ok(())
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
