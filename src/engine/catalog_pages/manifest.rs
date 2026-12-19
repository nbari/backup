//! The manifest plaintext, in big-endian order: page size and count (u32),
//! image digest (32 bytes), piece count (u32), then pieces in digest order.
//! A piece record contains its digest, sealed length (u64) and pages (u16).
//! Next come the run count (u32) and the runs in image order. Each run names
//! a dictionary index (u32), first slot and count (u16). Indices and slots
//! start at zero. Adjacent consecutive slots of one piece form one run.

use super::{
    Envelope, IMAGE_MAX, MANIFEST_MAGIC, MANIFEST_MAX, MANIFEST_MIN, ManifestAt, PAGE_SIZE,
    PIECE_PAGES, array, check_digest,
    dictionary::{Dictionary, PIECE_LEN, SlotCheck},
    open_body, read_format, reader, seal,
};
use crate::{
    storage::spool::{Scratch, Spool, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, ensure};
use std::io::{self, BufWriter, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};

const HEADER_LEN: usize = 4 + 4 + 32 + 4;
const RUN_LEN: usize = 4 + 2 + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Image {
    pub(crate) pages: u32,
    pub(crate) digest: [u8; 32],
}

impl Image {
    fn read_header(input: &mut impl Read) -> Result<(Self, u32)> {
        let page_size = u32::from_be_bytes(array(input)?);
        ensure!(page_size == PAGE_SIZE, "invalid catalog page size");
        let image = Self {
            pages: u32::from_be_bytes(array(input)?),
            digest: array(input)?,
        };
        image.check()?;
        let piece_count = u32::from_be_bytes(array(input)?);
        image.check_pieces(piece_count)?;
        Ok((image, piece_count))
    }

    pub(super) fn check(self) -> Result<()> {
        ensure!(
            self.pages > 0 && u64::from(self.pages) * u64::from(PAGE_SIZE) <= IMAGE_MAX,
            "invalid image page count"
        );
        Ok(())
    }

    pub(super) fn check_pieces(self, count: u32) -> Result<()> {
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
    pub(super) fn read(reader: &mut impl Read) -> Result<Self> {
        Ok(Self {
            piece: u32::from_be_bytes(array(reader)?),
            slot: u16::from_be_bytes(array(reader)?),
            count: u16::from_be_bytes(array(reader)?),
        })
    }

    pub(super) fn write(self, out: &mut impl Write) -> Result<()> {
        let mut bytes = [0; RUN_LEN];
        let (piece, tail) = bytes.split_at_mut(4);
        let (slot, count) = tail.split_at_mut(2);
        piece.copy_from_slice(&self.piece.to_be_bytes());
        slot.copy_from_slice(&self.slot.to_be_bytes());
        count.copy_from_slice(&self.count.to_be_bytes());
        Ok(out.write_all(&bytes)?)
    }
}

/// Read the dictionary and runs from the authenticated spool after the
/// entire map has been validated.
pub(crate) struct Manifest {
    image: Image,
    piece_count: u32,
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
            ManifestOutput::new(scratch),
        )?;
        Self::decode(plain.spool.finish(), scratch)
    }

    fn decode(plain: Spooled, scratch: &Scratch) -> Result<Self> {
        let mut input = reader(&plain, 0);
        let (image, piece_count) = Image::read_header(&mut input)?;
        let dictionary = Dictionary {
            bytes: &plain,
            offset: HEADER_LEN as u64,
            count: piece_count,
        };
        let run_offset = dictionary.offset + u64::from(piece_count) * PIECE_LEN as u64 + 4;
        ensure!(run_offset <= plain.digest().len, "short piece dictionary");
        let mut input = reader(&plain, run_offset - 4);
        let run_count = u32::from_be_bytes(array(&mut input)?);
        image.check_runs(run_count)?;
        ensure!(
            run_offset + u64::from(run_count) * RUN_LEN as u64 == plain.digest().len,
            "short page map or trailing manifest bytes"
        );
        let mut map = MapCheck::new(image, dictionary, scratch)?;
        for _ in 0..run_count {
            map.take(Run::read(&mut input)?)?;
        }
        map.finish()?;
        Ok(Self {
            image,
            piece_count,
            plain,
            run_offset,
            run_count,
        })
    }

    pub(crate) fn image(&self) -> Image {
        self.image
    }

    pub(crate) fn pieces(&self) -> impl ExactSizeIterator<Item = Result<super::Piece>> + '_ {
        Dictionary {
            bytes: &self.plain,
            offset: HEADER_LEN as u64,
            count: self.piece_count,
        }
        .pieces()
    }

    pub(crate) fn runs(&self) -> impl ExactSizeIterator<Item = Result<Run>> + '_ {
        let mut input = reader(&self.plain, self.run_offset);
        (0..self.run_count).map(move |_| Run::read(&mut input))
    }

    #[cfg(test)]
    pub(super) fn is_spilled(&self) -> bool {
        self.plain.in_memory().is_none()
    }
}

#[derive(Clone, Copy)]
enum Section {
    Header,
    Dictionary { image: Image, left: u64 },
    RunCount(Image),
    Runs(u64),
}

/// Bound the spool as the counts arrive. Only the header and run count need
/// buffering across writes. The rest goes straight to private scratch.
struct ManifestOutput {
    spool: Spool,
    section: Section,
    field: Vec<u8>,
}

impl ManifestOutput {
    fn new(scratch: &Scratch) -> Self {
        Self {
            spool: scratch.spool(),
            section: Section::Header,
            field: Vec::with_capacity(HEADER_LEN),
        }
    }

    fn field(&mut self, bytes: &mut &[u8], size: usize) -> bool {
        let (part, rest) = bytes.split_at(bytes.len().min(size - self.field.len()));
        *bytes = rest;
        self.field.extend_from_slice(part);
        self.field.len() == size
    }
}

impl Write for ManifestOutput {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len();
        while !bytes.is_empty() {
            self.section = match self.section {
                Section::Header => {
                    if !self.field(&mut bytes, HEADER_LEN) {
                        break;
                    }
                    let (image, count) =
                        Image::read_header(&mut self.field.as_slice()).map_err(io::Error::other)?;
                    self.spool.write_all(&self.field)?;
                    self.field.clear();
                    Section::Dictionary {
                        image,
                        left: u64::from(count) * PIECE_LEN as u64,
                    }
                }
                Section::Dictionary { image, left } => {
                    let n = left.min(bytes.len() as u64);
                    let (part, rest) =
                        bytes.split_at(usize::try_from(n).map_err(io::Error::other)?);
                    self.spool.write_all(part)?;
                    bytes = rest;
                    if n == left {
                        Section::RunCount(image)
                    } else {
                        Section::Dictionary {
                            image,
                            left: left - n,
                        }
                    }
                }
                Section::RunCount(image) => {
                    if !self.field(&mut bytes, 4) {
                        break;
                    }
                    let count = u32::from_be_bytes(array(&mut self.field.as_slice())?);
                    image.check_runs(count).map_err(io::Error::other)?;
                    self.spool.write_all(&self.field)?;
                    self.field.clear();
                    Section::Runs(u64::from(count) * RUN_LEN as u64)
                }
                Section::Runs(left) => {
                    let n = bytes.len() as u64;
                    if n > left {
                        return Err(io::Error::other(
                            "trailing manifest bytes exceed its plaintext bound",
                        ));
                    }
                    self.spool.write_all(bytes)?;
                    bytes = &[];
                    Section::Runs(left - n)
                }
            };
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.spool.flush()
    }
}

pub(super) fn seal_mapped_manifest(
    image: Image,
    dictionary: Dictionary<'_>,
    run_count: u32,
    runs: impl IntoIterator<Item = Result<Run>>,
    recipients: &[PublicKey],
    at: ManifestAt<'_>,
    scratch: &Scratch,
) -> Result<Spooled> {
    let piece_count = dictionary.count;
    image.check()?;
    image.check_runs(run_count)?;
    let mut map = MapCheck::new(image, dictionary, scratch)?;
    let sealed = seal(Envelope::Manifest(at), recipients, scratch, |out| {
        let mut out = BufWriter::new(out);
        out.write_all(&PAGE_SIZE.to_be_bytes())?;
        out.write_all(&image.pages.to_be_bytes())?;
        out.write_all(&image.digest)?;
        out.write_all(&piece_count.to_be_bytes())?;
        for piece in dictionary.pieces() {
            piece?.write(&mut out)?;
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

struct MapCheck<'a> {
    image: Image,
    slots: SlotCheck<'a>,
    covered: u32,
    previous: Option<Run>,
}

impl<'a> MapCheck<'a> {
    fn new(image: Image, dictionary: Dictionary<'a>, scratch: &Scratch) -> Result<Self> {
        dictionary.check(image, None)?;
        Ok(Self {
            image,
            slots: SlotCheck::new(dictionary, scratch)?,
            covered: 0,
            previous: None,
        })
    }

    fn take(&mut self, run: Run) -> Result<()> {
        ensure!(
            self.previous
                .is_none_or(|prev| prev.piece != run.piece || prev.slot + prev.count != run.slot),
            "adjacent runs can be joined"
        );
        self.slots.take(run.piece, run.slot, run.count)?;
        self.covered += u32::from(run.count);
        ensure!(
            self.covered <= self.image.pages,
            "runs exceed the image page count"
        );
        self.previous = Some(run);
        Ok(())
    }

    fn finish(self) -> Result<()> {
        ensure!(
            self.covered == self.image.pages,
            "runs do not cover the image"
        );
        self.slots.finish()
    }
}

#[cfg(test)]
pub(crate) fn seal_manifest(
    image: Image,
    pieces: &[super::Piece],
    run_count: u32,
    runs: impl IntoIterator<Item = Result<Run>>,
    recipients: &[PublicKey],
    at: ManifestAt<'_>,
    scratch: &Scratch,
) -> Result<Spooled> {
    let list = super::send_list::PieceList::write(pieces.iter().copied().map(Ok), scratch)?;
    seal_mapped_manifest(
        image,
        list.dictionary(),
        run_count,
        runs,
        recipients,
        at,
        scratch,
    )
}

#[cfg(test)]
mod memory_tests {
    use super::*;
    use crate::engine::catalog_pages::{Piece, send_list::PieceList};

    fn pieces(count: u32) -> impl ExactSizeIterator<Item = Result<Piece>> {
        (0..count).map(|index| {
            let mut hash = [0; 32];
            hash.get_mut(..4)
                .context("short digest")?
                .copy_from_slice(&index.to_be_bytes());
            Ok(Piece {
                sealed: BlobDigest { hash, len: 512 },
                pages: PIECE_PAGES,
            })
        })
    }

    #[test]
    fn full_piece_dictionaries_send_lists_and_slots_spill_with_a_small_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::new(dir.path()).keeping_in_memory(128);
        for count in [256, 4096] {
            let image = Image {
                pages: count * u32::from(PIECE_PAGES),
                digest: [0; 32],
            };
            let list = PieceList::write(pieces(count), &scratch)?;
            assert!(list.dictionary().bytes.in_memory().is_none());
            let mut map = MapCheck::new(image, list.dictionary(), &scratch)?;
            let mut send = PieceList::difference(list.pieces(), std::iter::empty(), &scratch)?;
            assert_eq!(send.len(), count);
            assert!(send.dictionary().bytes.in_memory().is_none());
            assert_eq!(send.get(count - 1)?, list.get(count - 1)?);
            assert_eq!(map.slots.resident_slot_bytes(), 128);

            // Revisit every piece after eviction of its first half's bits.
            let half = PIECE_PAGES / 2;
            for slot in [0, half] {
                for piece in 0..count {
                    map.take(Run {
                        piece,
                        slot,
                        count: half,
                    })?;
                }
            }
            assert_eq!(map.slots.resident_slot_bytes(), 128);
            map.finish()?;

            send = PieceList::difference(list.pieces(), pieces(count - 1), &scratch)?;
            assert_eq!(send.len(), 1);
            assert_eq!(send.get(0)?, list.get(count - 1)?);
        }
        Ok(())
    }
}
