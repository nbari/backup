//! Local evidence, anchored by the BLAKE3 of the complete file in SQLite.
//! The manifest digest and the piece dictionary also describe the closure.
//! Per-page hashes and locations follow in SQLite slot order.

use super::{
    Piece, array,
    manifest::{Image, MapCheck, Run, check_sealed_len},
    reader,
};
use crate::{
    storage::spool::{Scratch, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::FileExt as _,
};

const MAGIC: [u8; 9] = *b"backupS\0\x01";
pub(crate) const HEADER_LEN: usize = 9 + 4 + 32 + 8 + 4;
const PIECE_LEN: usize = 32 + 8 + 2;
const PAGE_LEN: usize = 32 + 4 + 2;
struct Header {
    image: Image,
    count: u32,
}

impl Header {
    fn read(input: &mut impl Read, manifest: BlobDigest) -> Result<Self> {
        ensure!(
            array::<9>(input)? == MAGIC,
            "invalid publication state format"
        );
        let image = Image {
            pages: u32::from_be_bytes(array(input)?),
            digest: [0; 32],
        };
        image.check()?;
        let named = BlobDigest {
            hash: array(input)?,
            len: u64::from_be_bytes(array(input)?),
        };
        ensure!(
            manifest == named,
            "publication state names another manifest"
        );
        check_sealed_len(named.len)?;
        let count = u32::from_be_bytes(array(input)?);
        image.check_pieces(count)?;
        Ok(Self { image, count })
    }

    fn page_offset(&self) -> u64 {
        HEADER_LEN as u64 + u64::from(self.count) * PIECE_LEN as u64
    }

    fn len(&self) -> u64 {
        self.page_offset() + u64::from(self.image.pages) * PAGE_LEN as u64
    }
}

pub(crate) fn checked_len(header: &[u8; HEADER_LEN], manifest: BlobDigest) -> Result<u64> {
    Ok(Header::read(&mut header.as_slice(), manifest)?.len())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Page {
    pub hash: [u8; 32],
    pub piece: u32,
    pub slot: u16,
}

impl Page {
    fn read(input: &mut impl Read) -> Result<Self> {
        Ok(Self {
            hash: array(input)?,
            piece: u32::from_be_bytes(array(input)?),
            slot: u16::from_be_bytes(array(input)?),
        })
    }

    fn check(self, map: &mut MapCheck<'_>) -> Result<()> {
        map.take_slots(Run {
            piece: self.piece,
            slot: self.slot,
            count: 1,
        })
    }
}

fn read_piece(input: &mut impl Read) -> Result<Piece> {
    Ok(Piece {
        sealed: BlobDigest {
            hash: array(input)?,
            len: u64::from_be_bytes(array(input)?),
        },
        pages: u16::from_be_bytes(array(input)?),
    })
}

/// An authenticated, checked state for verification, with the dictionary
/// and map in a bounded spool.
pub(crate) struct Closure {
    bytes: Spooled,
    count: u32,
}

impl Closure {
    pub(crate) fn open(
        bytes: Spooled,
        anchor: [u8; 32],
        manifest: BlobDigest,
        scratch: &Scratch,
    ) -> Result<Self> {
        ensure!(
            bytes.digest().hash == anchor,
            "publication state digest differs"
        );
        let header = Header::read(&mut reader(&bytes, 0), manifest)?;
        ensure!(
            bytes.digest().len == header.len(),
            "invalid publication state length"
        );
        let closure = Self {
            bytes,
            count: header.count,
        };
        closure.check_dictionary(header.image)?;
        closure.check_map(&header, scratch)?;
        Ok(closure)
    }

    pub(crate) fn pieces(&self) -> impl Iterator<Item = Result<Piece>> + '_ {
        let mut input = reader(&self.bytes, HEADER_LEN as u64);
        (0..self.count).map(move |_| read_piece(&mut input))
    }

    /// Both streams are ordered by digest.
    pub(crate) fn uses_lost_piece(&self, lost: &Spooled) -> Result<bool> {
        let mut input = reader(lost, 0);
        let mut lost = (0..lost.digest().len / 32).map(|_| array::<32>(&mut input));
        let mut next = lost.next().transpose()?;
        for piece in self.pieces() {
            let hash = piece?.sealed.hash;
            while next.is_some_and(|missing| missing < hash) {
                next = lost.next().transpose()?;
            }
            match next {
                None => return Ok(false),
                Some(missing) if missing == hash => return Ok(true),
                Some(_) => {}
            }
        }
        Ok(false)
    }

    fn check_dictionary(&self, image: Image) -> Result<()> {
        let mut previous = None;
        let mut total = 0;
        for piece in self.pieces() {
            let piece = piece?;
            piece.check()?;
            ensure!(
                previous.is_none_or(|hash| hash < piece.sealed.hash),
                "unordered or duplicate piece digest"
            );
            previous = Some(piece.sealed.hash);
            total += u32::from(piece.pages);
            ensure!(
                total <= 2 * image.pages,
                "pieces exceed the plaintext fetch bound"
            );
        }
        Ok(())
    }

    fn check_map(&self, header: &Header, scratch: &Scratch) -> Result<()> {
        let mut seen = SlotBits::new(self.count, scratch)?;
        let mut slots = Slots::default();
        let mut used = 0;
        let mut input = reader(&self.bytes, header.page_offset());
        for _ in 0..header.image.pages {
            let page = Page::read(&mut input)?;
            ensure!(page.piece < self.count, "unknown piece in page map");
            if slots.piece != Some(page.piece) {
                slots.load(page.piece, &mut seen, &self.bytes)?;
            }
            used += u32::from(slots.mark(page.slot)?);
        }
        ensure!(used == self.count, "unreferenced dictionary piece");
        Ok(())
    }
}

const SLOT_BYTES: usize = super::PIECE_PAGES as usize / 8;

enum SlotBits {
    Memory(Vec<[u8; SLOT_BYTES]>),
    File(File),
}

impl SlotBits {
    fn new(count: u32, scratch: &Scratch) -> Result<Self> {
        let len = u64::from(count) * SLOT_BYTES as u64;
        if len <= scratch.memory_limit() as u64 {
            let count = usize::try_from(count)?;
            let mut bits = Vec::new();
            bits.try_reserve_exact(count)?;
            bits.resize(count, [0; SLOT_BYTES]);
            Ok(Self::Memory(bits))
        } else {
            let file = scratch.file()?;
            file.set_len(len)?;
            Ok(Self::File(file))
        }
    }

    fn save(&mut self, piece: u32, bits: &[u8; SLOT_BYTES]) -> Result<()> {
        match self {
            Self::Memory(all) => {
                *all.get_mut(usize::try_from(piece)?)
                    .ok_or_else(|| anyhow::anyhow!("missing piece bitmap"))? = *bits;
            }
            Self::File(file) => file.write_all_at(bits, u64::from(piece) * SLOT_BYTES as u64)?,
        }
        Ok(())
    }

    fn read(&self, piece: u32, bits: &mut [u8; SLOT_BYTES]) -> Result<()> {
        match self {
            Self::Memory(all) => {
                *bits = *all
                    .get(usize::try_from(piece)?)
                    .ok_or_else(|| anyhow::anyhow!("missing piece bitmap"))?;
            }
            Self::File(file) => file.read_exact_at(bits, u64::from(piece) * SLOT_BYTES as u64)?,
        }
        Ok(())
    }
}

// Keep one piece's slot bits in memory. Consecutive pages from that piece
// need no extra reads or writes of the bitmap.
struct Slots {
    piece: Option<u32>,
    pages: u16,
    bits: [u8; SLOT_BYTES],
    used: bool,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            piece: None,
            pages: 0,
            bits: [0; SLOT_BYTES],
            used: false,
        }
    }
}

impl Slots {
    fn load(&mut self, piece: u32, seen: &mut SlotBits, state: &Spooled) -> Result<()> {
        if let Some(previous) = self.piece {
            seen.save(previous, &self.bits)?;
        }
        seen.read(piece, &mut self.bits)?;
        let offset = HEADER_LEN as u64 + u64::from(piece) * PIECE_LEN as u64;
        self.pages = read_piece(&mut super::Reader {
            blob: state,
            offset,
        })?
        .pages;
        self.piece = Some(piece);
        self.used = self.bits.iter().any(|&byte| byte != 0);
        Ok(())
    }

    fn mark(&mut self, slot: u16) -> Result<bool> {
        ensure!(slot < self.pages, "page slot outside its piece");
        let byte = self
            .bits
            .get_mut(usize::from(slot / 8))
            .ok_or_else(|| anyhow::anyhow!("missing piece slot bit"))?;
        let bit = 1 << (slot % 8);
        ensure!(*byte & bit == 0, "page slots overlap in a piece");
        *byte |= bit;
        Ok(!std::mem::replace(&mut self.used, true))
    }
}

pub(crate) struct State {
    bytes: Spooled,
    pieces: Vec<Piece>,
    page_count: u32,
    page_offset: u64,
    map_digest: [u8; 32],
}

impl State {
    pub(crate) fn open(bytes: Spooled, anchor: [u8; 32], manifest: BlobDigest) -> Result<Self> {
        ensure!(
            bytes.digest().hash == anchor,
            "publication state digest differs"
        );
        let mut input = reader(&bytes, 0);
        let header = Header::read(&mut input, manifest)?;
        ensure!(
            bytes.digest().len == header.len(),
            "invalid publication state length"
        );
        let (image, count) = (header.image, header.count);
        let page_offset = header.page_offset();
        let page_count = image.pages;

        // Include the section counts to delimit the records. The manifest
        // binds this state to a destination and generation, while the map
        // can be shared by destinations that hold the same pieces and pages.
        let mut digest = blake3::Hasher::new();
        digest.update(&count.to_be_bytes());
        digest.update(&page_count.to_be_bytes());
        let mut pieces = Vec::new();
        pieces.try_reserve_exact(usize::try_from(count)?)?;
        for _ in 0..count {
            let record = array::<PIECE_LEN>(&mut input)?;
            digest.update(&record);
            pieces.push(read_piece(&mut record.as_slice())?);
        }
        let mut map = MapCheck::new(image, &pieces)?;
        for _ in 0..page_count {
            let record = array::<PAGE_LEN>(&mut input)?;
            Page::read(&mut record.as_slice())?.check(&mut map)?;
            digest.update(&record);
        }
        map.finish()?;
        Ok(Self {
            bytes,
            pieces,
            page_count,
            page_offset,
            map_digest: *digest.finalize().as_bytes(),
        })
    }

    #[cfg(test)]
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.bytes.digest().hash
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn map_digest(&self) -> [u8; 32] {
        self.map_digest
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pages(&self) -> impl ExactSizeIterator<Item = Result<Page>> + '_ {
        let mut input = reader(&self.bytes, self.page_offset);
        (0..self.page_count).map(move |_| Page::read(&mut input))
    }
}

/// Write a state to private scratch before its digest is recorded.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn encode(
    out: &mut impl Write,
    manifest: BlobDigest,
    pages: u32,
    pieces: &[Piece],
    mapping: impl IntoIterator<Item = Result<Page>>,
) -> Result<()> {
    let image = Image {
        pages,
        digest: [0; 32],
    };
    let count = u32::try_from(pieces.len())?;
    image.check()?;
    image.check_pieces(count)?;
    check_sealed_len(manifest.len)?;
    let mut map = MapCheck::new(image, pieces)?;
    out.write_all(&MAGIC)?;
    out.write_all(&pages.to_be_bytes())?;
    out.write_all(&manifest.hash)?;
    out.write_all(&manifest.len.to_be_bytes())?;
    out.write_all(&count.to_be_bytes())?;
    for piece in pieces {
        out.write_all(&piece.sealed.hash)?;
        out.write_all(&piece.sealed.len.to_be_bytes())?;
        out.write_all(&piece.pages.to_be_bytes())?;
    }
    for page in mapping {
        let page = page?;
        page.check(&mut map)?;
        out.write_all(&page.hash)?;
        out.write_all(&page.piece.to_be_bytes())?;
        out.write_all(&page.slot.to_be_bytes())?;
    }
    map.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paged_dependencies_slot_bits_spill_above_the_memory_limit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let scratch = Scratch::new(directory.path().join("missing")).keeping_in_memory(SLOT_BYTES);
        assert!(matches!(SlotBits::new(1, &scratch)?, SlotBits::Memory(_)));
        assert!(SlotBits::new(2, &scratch).is_err());

        let scratch = Scratch::new(directory.path()).keeping_in_memory(SLOT_BYTES);
        let mut seen = SlotBits::new(2, &scratch)?;
        assert!(matches!(seen, SlotBits::File(_)));
        seen.save(0, &[1; SLOT_BYTES])?;
        let mut bits = [0; SLOT_BYTES];
        seen.read(1, &mut bits)?;
        assert_eq!(bits, [0; SLOT_BYTES]);
        seen.read(0, &mut bits)?;
        assert_eq!(bits, [1; SLOT_BYTES]);
        Ok(())
    }
}
