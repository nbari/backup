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
            let mut record = record.as_slice();
            pieces.push(Piece {
                sealed: BlobDigest {
                    hash: array(&mut record)?,
                    len: u64::from_be_bytes(array(&mut record)?),
                },
                pages: u16::from_be_bytes(array(&mut record)?),
            });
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
