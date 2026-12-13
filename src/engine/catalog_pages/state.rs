//! Local evidence, anchored by the BLAKE3 of the complete file in SQLite.
//! The manifest digest and the piece dictionary also describe the closure.
//! Per-page hashes and locations follow in SQLite slot order.

use super::{
    Piece, array,
    manifest::{Image, MapCheck, Run, check_sealed_len},
    reader,
};
use crate::{storage::spool::Spooled, utils::hash::BlobDigest};
use anyhow::{Result, ensure};
use std::io::{Read, Write};

const MAGIC: [u8; 9] = *b"backupS\0\x01";
const HEADER_LEN: u64 = 9 + 4 + 32 + 8 + 4;
const PIECE_LEN: u64 = 32 + 8 + 2;
const PAGE_LEN: u64 = 32 + 4 + 2;
pub(crate) const MAX_LEN: u64 =
    HEADER_LEN + (super::IMAGE_MAX / super::PAGE_SIZE as u64) * (PIECE_LEN + PAGE_LEN);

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

pub(crate) struct State {
    bytes: Spooled,
    pieces: Vec<Piece>,
    page_count: u32,
    page_offset: u64,
}

impl State {
    pub(crate) fn open(bytes: Spooled, anchor: [u8; 32], manifest: BlobDigest) -> Result<Self> {
        ensure!(
            bytes.digest().hash == anchor,
            "publication state digest differs"
        );
        let mut input = reader(&bytes, 0);
        ensure!(
            array::<9>(&mut input)? == MAGIC,
            "invalid publication state format"
        );
        let page_count = u32::from_be_bytes(array(&mut input)?);
        let image = Image {
            pages: page_count,
            digest: [0; 32],
        };
        image.check()?;
        let named = BlobDigest {
            hash: array(&mut input)?,
            len: u64::from_be_bytes(array(&mut input)?),
        };
        ensure!(
            manifest == named,
            "publication state names another manifest"
        );
        check_sealed_len(named.len)?;
        let count = u32::from_be_bytes(array(&mut input)?);
        image.check_pieces(count)?;
        let page_offset = HEADER_LEN + u64::from(count) * PIECE_LEN;
        ensure!(
            bytes.digest().len == page_offset + u64::from(page_count) * PAGE_LEN,
            "invalid publication state length"
        );

        let mut pieces = Vec::new();
        pieces.try_reserve_exact(usize::try_from(count)?)?;
        for _ in 0..count {
            pieces.push(Piece {
                sealed: BlobDigest {
                    hash: array(&mut input)?,
                    len: u64::from_be_bytes(array(&mut input)?),
                },
                pages: u16::from_be_bytes(array(&mut input)?),
            });
        }
        let mut map = MapCheck::new(image, &pieces)?;
        for _ in 0..page_count {
            Page::read(&mut input)?.check(&mut map)?;
        }
        map.finish()?;
        Ok(Self {
            bytes,
            pieces,
            page_count,
            page_offset,
        })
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
