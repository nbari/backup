//! The manifest plaintext, in big-endian order: page size and count (u32),
//! image digest (32 bytes), piece count (u32), then pieces in digest order.
//! A piece record contains its digest, sealed length (u64) and pages (u16).
//! Next come the run count (u32) and the runs in image order. Each run names
//! a dictionary index (u32), first slot and count (u16). Indices and slots
//! start at zero. Adjacent consecutive slots of one piece form one run.

use super::{
    Envelope, IMAGE_MAX, MANIFEST_MAGIC, MANIFEST_MAX, MANIFEST_MIN, ManifestAt, PAGE_SIZE,
    PIECE_PAGES, Piece, array, check_digest, open_body, read_format, reader, seal,
};
use crate::{
    storage::spool::{Scratch, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, ensure};
use std::io::{BufWriter, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};

const HEADER_LEN: u64 = 4 + 4 + 32 + 4;
const PIECE_LEN: u64 = 32 + 8 + 2;
const RUN_LEN: usize = 4 + 2 + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Image {
    pub(crate) pages: u32,
    pub(crate) digest: [u8; 32],
}

impl Image {
    fn check(self) -> Result<()> {
        ensure!(
            self.pages > 0 && u64::from(self.pages) * u64::from(PAGE_SIZE) <= IMAGE_MAX,
            "invalid image page count"
        );
        Ok(())
    }

    fn check_pieces(self, count: u32) -> Result<()> {
        ensure!(
            count > 0
                && count <= self.pages
                && count <= 2 * self.pages.div_ceil(u32::from(PIECE_PAGES)),
            "invalid piece dictionary count"
        );
        Ok(())
    }

    fn check_runs(self, count: u32) -> Result<()> {
        ensure!((1..=self.pages).contains(&count), "invalid page run count");
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Run {
    pub(crate) piece: u32,
    pub(crate) slot: u16,
    pub(crate) count: u16,
}

impl Run {
    fn read(reader: &mut impl Read) -> Result<Self> {
        Ok(Self {
            piece: u32::from_be_bytes(array(reader)?),
            slot: u16::from_be_bytes(array(reader)?),
            count: u16::from_be_bytes(array(reader)?),
        })
    }

    fn write(self, out: &mut impl Write) -> Result<()> {
        let mut bytes = [0; RUN_LEN];
        let (piece, tail) = bytes.split_at_mut(4);
        let (slot, count) = tail.split_at_mut(2);
        piece.copy_from_slice(&self.piece.to_be_bytes());
        slot.copy_from_slice(&self.slot.to_be_bytes());
        count.copy_from_slice(&self.count.to_be_bytes());
        Ok(out.write_all(&bytes)?)
    }
}

/// Only the piece dictionary stays resident. Runs can be read sequentially
/// from the authenticated spool after the entire map has been validated.
pub(crate) struct Manifest {
    image: Image,
    pieces: Vec<Piece>,
    plain: Spooled,
    run_offset: u64,
    run_count: u32,
}

impl Manifest {
    pub(crate) fn open(
        sealed: &Spooled,
        expected: BlobDigest,
        recipient: &StaticSecret,
        at: ManifestAt<'_>,
        scratch: &Scratch,
    ) -> Result<Self> {
        check_digest(sealed, expected)?;
        check_sealed_len(expected.len)?;
        let mut input = reader(sealed, 0);
        read_format(&mut input, MANIFEST_MAGIC)?;
        let destination = array::<16>(&mut input)?;
        let generation = u64::from_be_bytes(array(&mut input)?);
        ensure!(
            destination == at.destination && generation == at.generation.get(),
            "manifest is for a different destination or generation"
        );
        let plain = open_body(
            Envelope::Manifest(at),
            &mut input,
            recipient,
            MANIFEST_MAX,
            scratch,
        )?;
        Self::decode(plain)
    }

    fn decode(plain: Spooled) -> Result<Self> {
        let mut input = reader(&plain, 0);
        let page_size = u32::from_be_bytes(array(&mut input)?);
        ensure!(page_size == PAGE_SIZE, "invalid catalog page size");
        let image = Image {
            pages: u32::from_be_bytes(array(&mut input)?),
            digest: array(&mut input)?,
        };
        image.check()?;
        let piece_count = u32::from_be_bytes(array(&mut input)?);
        image.check_pieces(piece_count)?;
        let run_offset = HEADER_LEN + u64::from(piece_count) * PIECE_LEN + 4;
        ensure!(run_offset <= plain.digest().len, "short piece dictionary");

        let mut pieces = Vec::new();
        for _ in 0..piece_count {
            let piece = Piece {
                sealed: BlobDigest {
                    hash: array(&mut input)?,
                    len: u64::from_be_bytes(array(&mut input)?),
                },
                pages: u16::from_be_bytes(array(&mut input)?),
            };
            piece.check()?;
            pieces.try_reserve(1)?;
            pieces.push(piece);
        }
        let run_count = u32::from_be_bytes(array(&mut input)?);
        image.check_runs(run_count)?;
        ensure!(
            run_offset + u64::from(run_count) * RUN_LEN as u64 == plain.digest().len,
            "short page map or trailing manifest bytes"
        );
        let mut map = MapCheck::new(image, &pieces)?;
        for _ in 0..run_count {
            map.take(Run::read(&mut input)?)?;
        }
        map.finish()?;
        Ok(Self {
            image,
            pieces,
            plain,
            run_offset,
            run_count,
        })
    }

    pub(crate) fn image(&self) -> Image {
        self.image
    }

    pub(crate) fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    pub(crate) fn runs(&self) -> impl ExactSizeIterator<Item = Result<Run>> + '_ {
        let mut input = reader(&self.plain, self.run_offset);
        (0..self.run_count).map(move |_| Run::read(&mut input))
    }
}

pub(crate) fn seal_manifest(
    image: Image,
    pieces: &[Piece],
    run_count: u32,
    runs: impl IntoIterator<Item = Result<Run>>,
    recipient: &PublicKey,
    at: ManifestAt<'_>,
    scratch: &Scratch,
) -> Result<Spooled> {
    let piece_count = u32::try_from(pieces.len())?;
    image.check()?;
    image.check_pieces(piece_count)?;
    image.check_runs(run_count)?;
    let mut map = MapCheck::new(image, pieces)?;
    let sealed = seal(Envelope::Manifest(at), recipient, scratch, |out| {
        let mut out = BufWriter::new(out);
        out.write_all(&PAGE_SIZE.to_be_bytes())?;
        out.write_all(&image.pages.to_be_bytes())?;
        out.write_all(&image.digest)?;
        out.write_all(&piece_count.to_be_bytes())?;
        for piece in pieces {
            out.write_all(&piece.sealed.hash)?;
            out.write_all(&piece.sealed.len.to_be_bytes())?;
            out.write_all(&piece.pages.to_be_bytes())?;
        }
        out.write_all(&run_count.to_be_bytes())?;
        let mut runs = runs.into_iter();
        for _ in 0..run_count {
            let run = runs.next().context("fewer runs than declared")??;
            map.take(run)?;
            run.write(&mut out)?;
        }
        ensure!(runs.next().is_none(), "more runs than declared");
        map.finish()?;
        Ok(out.flush()?)
    })?;
    check_sealed_len(sealed.digest().len)?;
    Ok(sealed)
}

pub(super) fn check_sealed_len(len: u64) -> Result<()> {
    ensure!(
        (MANIFEST_MIN..=MANIFEST_MAX).contains(&len),
        "invalid sealed manifest length"
    );
    Ok(())
}

struct Slots {
    start: u32,
    used: bool,
}

struct MapCheck<'a> {
    image: Image,
    pieces: &'a [Piece],
    slots: Vec<Slots>,
    seen: Vec<u8>,
    covered: u32,
    previous: Option<Run>,
}

impl<'a> MapCheck<'a> {
    fn new(image: Image, pieces: &'a [Piece]) -> Result<Self> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(pieces.len())?;
        let mut total = 0;
        let mut previous = None;
        for piece in pieces {
            piece.check()?;
            ensure!(
                previous.is_none_or(|hash| hash < piece.sealed.hash),
                "unordered or duplicate piece digest"
            );
            previous = Some(piece.sealed.hash);
            slots.push(Slots {
                start: total,
                used: false,
            });
            total += u32::from(piece.pages);
            ensure!(
                total <= 2 * image.pages,
                "pieces exceed the plaintext fetch bound"
            );
        }
        // One bit per slot under the fetch bound, independent of how many
        // runs address the piece. The runs themselves stay in the spool.
        let bytes = usize::try_from(total.div_ceil(8))?;
        let mut seen = Vec::new();
        seen.try_reserve_exact(bytes)?;
        seen.resize(bytes, 0);
        Ok(Self {
            image,
            pieces,
            slots,
            seen,
            covered: 0,
            previous: None,
        })
    }

    fn take(&mut self, run: Run) -> Result<()> {
        let index = usize::try_from(run.piece)?;
        let piece = self
            .pieces
            .get(index)
            .context("run names an unknown piece")?;
        let end = run
            .slot
            .checked_add(run.count)
            .context("piece slot extent overflows")?;
        ensure!(
            run.count > 0 && end <= piece.pages,
            "run has an invalid slot extent"
        );
        ensure!(
            self.previous
                .is_none_or(|prev| prev.piece != run.piece || prev.slot + prev.count != run.slot),
            "adjacent runs can be joined"
        );
        self.covered += u32::from(run.count);
        ensure!(
            self.covered <= self.image.pages,
            "runs exceed the image page count"
        );

        let slots = self.slots.get_mut(index).context("missing piece slots")?;
        slots.used = true;
        for slot in run.slot..end {
            let bit = slots.start + u32::from(slot);
            let byte = self
                .seen
                .get_mut(usize::try_from(bit / 8)?)
                .context("missing slot bit")?;
            let mask = 1 << (bit % 8);
            ensure!(*byte & mask == 0, "runs overlap in a piece");
            *byte |= mask;
        }
        self.previous = Some(run);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        ensure!(
            self.covered == self.image.pages,
            "runs do not cover the image"
        );
        ensure!(
            self.slots.iter().all(|slots| slots.used),
            "unreferenced dictionary piece"
        );
        Ok(())
    }
}
