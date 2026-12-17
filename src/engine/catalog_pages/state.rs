//! Local evidence, anchored by the BLAKE3 of the complete file in SQLite.
//! The manifest digest and the piece dictionary also describe the closure.
//! Per-page hashes and locations follow in SQLite slot order.

use super::{
    Piece, array,
    dictionary::{Dictionary, PIECE_LEN, SlotCheck},
    manifest::{Image, check_sealed_len},
    reader,
};
use crate::{
    storage::spool::{Scratch, Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Result, ensure};
use std::io::{Read, Write};

const MAGIC: [u8; 9] = *b"backupS\0\x01";
pub(crate) const HEADER_LEN: usize = 9 + 4 + 32 + 8 + 4;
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
}

/// An authenticated, checked state for verification, with the dictionary
/// and map in a bounded spool.
pub(crate) struct Closure {
    bytes: Spooled,
    header: Header,
}

impl Closure {
    pub(crate) fn open(
        bytes: Spooled,
        anchor: [u8; 32],
        manifest: BlobDigest,
        scratch: &Scratch,
    ) -> Result<Self> {
        Self::checked(bytes, anchor, manifest, scratch, None)
    }

    fn checked(
        bytes: Spooled,
        anchor: [u8; 32],
        manifest: BlobDigest,
        scratch: &Scratch,
        mut digest: Option<&mut blake3::Hasher>,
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
        if let Some(digest) = digest.as_deref_mut() {
            digest.update(&header.count.to_be_bytes());
            digest.update(&header.image.pages.to_be_bytes());
        }
        let closure = Self { bytes, header };
        closure
            .dictionary()
            .check(closure.header.image, digest.as_deref_mut())?;
        closure.check_map(scratch, digest)?;
        Ok(closure)
    }

    fn dictionary(&self) -> Dictionary<'_> {
        Dictionary {
            bytes: &self.bytes,
            offset: HEADER_LEN as u64,
            count: self.header.count,
        }
    }

    pub(crate) fn pieces(&self) -> impl ExactSizeIterator<Item = Result<Piece>> + '_ {
        self.dictionary().pieces()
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

    fn check_map(&self, scratch: &Scratch, mut digest: Option<&mut blake3::Hasher>) -> Result<()> {
        let mut slots = SlotCheck::new(self.dictionary(), scratch)?;
        let mut input = reader(&self.bytes, self.header.page_offset());
        for _ in 0..self.header.image.pages {
            let record = array::<PAGE_LEN>(&mut input)?;
            if let Some(digest) = digest.as_deref_mut() {
                digest.update(&record);
            }
            let page = Page::read(&mut record.as_slice())?;
            slots.take(page.piece, page.slot, 1)?;
        }
        slots.finish()
    }
}

pub(crate) struct State {
    closure: Closure,
    map_digest: [u8; 32],
}

impl State {
    pub(crate) fn open(
        bytes: Spooled,
        anchor: [u8; 32],
        manifest: BlobDigest,
        scratch: &Scratch,
    ) -> Result<Self> {
        // The section counts delimit the shared map. Its digest excludes
        // the destination-bound manifest.
        let mut digest = blake3::Hasher::new();
        let closure = Closure::checked(bytes, anchor, manifest, scratch, Some(&mut digest))?;
        Ok(Self {
            closure,
            map_digest: *digest.finalize().as_bytes(),
        })
    }

    #[cfg(test)]
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.closure.bytes.digest().hash
    }

    pub(crate) fn map_digest(&self) -> [u8; 32] {
        self.map_digest
    }

    pub(crate) fn pieces(&self) -> impl ExactSizeIterator<Item = Result<Piece>> + '_ {
        self.closure.pieces()
    }

    pub(crate) fn pages(&self) -> impl ExactSizeIterator<Item = Result<Page>> + '_ {
        let mut input = reader(&self.closure.bytes, self.closure.header.page_offset());
        (0..self.closure.header.image.pages).map(move |_| Page::read(&mut input))
    }
}

/// Write a state to private scratch before its digest is recorded.
pub(super) fn encode_mapped(
    out: &mut impl Write,
    manifest: BlobDigest,
    pages: u32,
    dictionary: Dictionary<'_>,
    mapping: impl IntoIterator<Item = Result<Page>>,
) -> Result<()> {
    // The manifest already checked these locations as runs and the dictionary
    // is the same one. Write the locations in identical image order.
    out.write_all(&MAGIC)?;
    out.write_all(&pages.to_be_bytes())?;
    out.write_all(&manifest.hash)?;
    out.write_all(&manifest.len.to_be_bytes())?;
    out.write_all(&dictionary.count.to_be_bytes())?;
    for piece in dictionary.pieces() {
        piece?.write(out)?;
    }
    let mut mapping = mapping.into_iter();
    for _ in 0..pages {
        let page = mapping
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing page location"))??;
        out.write_all(&page.hash)?;
        out.write_all(&page.piece.to_be_bytes())?;
        out.write_all(&page.slot.to_be_bytes())?;
    }
    ensure!(mapping.next().is_none(), "extra page location");
    Ok(())
}

#[cfg(test)]
pub(crate) fn encode(
    out: &mut impl Write,
    manifest: BlobDigest,
    pages: u32,
    pieces: &[Piece],
    mapping: impl IntoIterator<Item = Result<Page>>,
    scratch: &Scratch,
) -> Result<()> {
    let list = super::send_list::PieceList::write(pieces.iter().copied().map(Ok), scratch)?;
    encode_mapped(out, manifest, pages, list.dictionary(), mapping)
}
