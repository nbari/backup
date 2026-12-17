//! Fixed-width records for sequential reads and indexed slot checks.

use super::{Piece, array, manifest::Image, reader};
use crate::{
    storage::spool::{Scratch, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Context as _, Result, ensure};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::FileExt as _,
};

pub(super) const PIECE_LEN: usize = 32 + 8 + 2;

impl Piece {
    pub(super) fn read(input: &mut impl Read) -> Result<Self> {
        Ok(Self {
            sealed: BlobDigest {
                hash: array(input)?,
                len: u64::from_be_bytes(array(input)?),
            },
            pages: u16::from_be_bytes(array(input)?),
        })
    }

    pub(super) fn write(self, out: &mut impl Write) -> Result<()> {
        out.write_all(&self.sealed.hash)?;
        out.write_all(&self.sealed.len.to_be_bytes())?;
        out.write_all(&self.pages.to_be_bytes())?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Dictionary<'a> {
    pub(super) bytes: &'a Spooled,
    pub(super) offset: u64,
    pub(super) count: u32,
}

impl Dictionary<'_> {
    pub(super) fn pieces(self) -> impl ExactSizeIterator<Item = Result<Piece>> {
        let mut input = reader(self.bytes, self.offset);
        (0..self.count).map(move |_| Piece::read(&mut input))
    }

    pub(super) fn get(self, piece: u32) -> Result<Piece> {
        ensure!(piece < self.count, "run names an unknown piece");
        let offset = self.offset + u64::from(piece) * PIECE_LEN as u64;
        let record = array::<PIECE_LEN>(&mut super::Reader {
            blob: self.bytes,
            offset,
        })?;
        Piece::read(&mut record.as_slice())
    }

    pub(super) fn check(self, image: Image, mut digest: Option<&mut blake3::Hasher>) -> Result<()> {
        image.check_pieces(self.count)?;
        let mut input = reader(self.bytes, self.offset);
        let mut previous = None;
        let mut total = 0;
        for _ in 0..self.count {
            let record = array::<PIECE_LEN>(&mut input)?;
            if let Some(digest) = digest.as_deref_mut() {
                digest.update(&record);
            }
            let piece = Piece::read(&mut record.as_slice())?;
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
}

pub(super) struct SlotCheck<'a> {
    dictionary: Dictionary<'a>,
    seen: SlotBits,
    slots: Slots,
    used: u32,
}

impl<'a> SlotCheck<'a> {
    pub(super) fn new(dictionary: Dictionary<'a>, scratch: &Scratch) -> Result<Self> {
        Ok(Self {
            dictionary,
            seen: SlotBits::new(dictionary.count, scratch)?,
            slots: Slots::default(),
            used: 0,
        })
    }

    pub(super) fn take(&mut self, piece: u32, slot: u16, count: u16) -> Result<()> {
        if self.slots.piece != Some(piece) {
            self.slots.load(piece, &mut self.seen, self.dictionary)?;
        }
        let end = slot
            .checked_add(count)
            .context("piece slot extent overflows")?;
        ensure!(
            count > 0 && end <= self.slots.pages,
            "run has an invalid slot extent"
        );
        for slot in slot..end {
            self.used += u32::from(self.slots.mark(slot)?);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn resident_slot_bytes(&self) -> usize {
        self.slots.bits.len()
            + match &self.seen {
                SlotBits::Memory(bits) => bits.capacity() * SLOT_BYTES,
                SlotBits::File(_) => 0,
            }
    }

    pub(super) fn finish(self) -> Result<()> {
        ensure!(
            self.used == self.dictionary.count,
            "unreferenced dictionary piece"
        );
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
    fn load(&mut self, piece: u32, seen: &mut SlotBits, dictionary: Dictionary<'_>) -> Result<()> {
        if let Some(previous) = self.piece {
            seen.save(previous, &self.bits)?;
        }
        self.pages = dictionary.get(piece)?.pages;
        seen.read(piece, &mut self.bits)?;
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
