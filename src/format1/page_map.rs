//! Canonical manifest dictionaries and page runs.

use std::io::{self, BufReader, Read, Write};

use zeroize::Zeroizing;

use super::{
    object_name::{ArchiveName, ArchiveObject},
    random::PieceKey,
    sealed_stream::{StreamLength, invalid},
};

pub const PAGE_SIZE: u32 = 4096;
pub(crate) const MAX_PAGES: u32 = 1 << 28;
pub(crate) const MAX_PIECE_PAGES: u16 = 256;
pub(super) const MAX_PIECE_LEN: u64 = 2 << 20;
pub(super) const PIECE_HEADER_LEN: u64 = 9;
const PIECE_RECORD_LEN: usize = 74;
const RUN_LEN: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    Names,
    Content,
}

impl MapKind {
    const fn header_len(self) -> u64 {
        match self {
            Self::Names => 76,
            Self::Content => 40,
        }
    }

    #[must_use]
    pub const fn max_plain_len(self) -> u64 {
        self.header_len()
            + PIECE_RECORD_LEN as u64 * max_pieces(MAX_PAGES) as u64
            + 4
            + RUN_LEN as u64 * MAX_PAGES as u64
    }
}

pub(crate) const fn max_pieces(pages: u32) -> u32 {
    let slots = 2 * pages.div_ceil(MAX_PIECE_PAGES as u32) + 64;
    if pages < slots { pages } else { slots }
}

/// A piece key is owned by its record and cleared when the record is dropped.
#[derive(Clone)]
pub struct PieceRecord {
    hash: blake3::Hash,
    length: u64,
    pages: u16,
    key: PieceKey,
}

impl PieceRecord {
    /// # Errors
    /// Refuses invalid piece lengths or page counts.
    pub fn new(hash: blake3::Hash, length: u64, pages: u16, key: PieceKey) -> io::Result<Self> {
        if !(1..=MAX_PIECE_PAGES).contains(&pages)
            || !(PIECE_HEADER_LEN + 16..=MAX_PIECE_LEN).contains(&length)
        {
            return Err(invalid("piece record"));
        }
        StreamLength::from_sealed(length - PIECE_HEADER_LEN)?;
        Ok(Self {
            hash,
            length,
            pages,
            key,
        })
    }

    #[must_use]
    pub fn name(&self) -> ArchiveName {
        ArchiveObject::Piece.name(self.hash)
    }

    #[must_use]
    pub fn hash(&self) -> blake3::Hash {
        self.hash
    }

    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    #[must_use]
    pub fn pages(&self) -> u16 {
        self.pages
    }

    #[must_use]
    pub fn key(&self) -> &PieceKey {
        &self.key
    }

    pub(crate) fn same_record(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;

        self.hash == other.hash
            && self.length == other.length
            && self.pages == other.pages
            && bool::from(self.key.expose_secret().ct_eq(other.key.expose_secret()))
    }

    /// Check the dictionary's stored extent and hash before using the piece.
    ///
    /// # Errors
    /// Refuses bytes inconsistent with this record.
    pub fn verify_bytes(&self, stored: &[u8]) -> io::Result<()> {
        if stored.len() as u64 != self.length {
            return Err(invalid("piece extent"));
        }
        if !self.name().matches_bytes(stored) {
            return Err(invalid("piece hash"));
        }
        Ok(())
    }

    fn read(input: &mut impl Read) -> io::Result<Self> {
        let hash = blake3::Hash::from_bytes(take(input)?);
        let length = u64::from_be_bytes(take(input)?);
        let pages = u16::from_be_bytes(take(input)?);
        let mut key = Zeroizing::new([0; 32]);
        input.read_exact(key.as_mut())?;
        Self::new(
            hash,
            length,
            pages,
            PieceKey::parse(key.as_ref()).map_err(io::Error::other)?,
        )
    }

    fn write(&self, output: &mut impl Write) -> io::Result<()> {
        output.write_all(self.hash.as_bytes())?;
        output.write_all(&self.length.to_be_bytes())?;
        output.write_all(&self.pages.to_be_bytes())?;
        output.write_all(self.key.expose_secret())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PageRun {
    pub piece: u32,
    pub first_slot: u16,
    pub pages: u16,
}

impl PageRun {
    fn read(input: &mut impl Read) -> io::Result<Self> {
        Ok(Self {
            piece: u32::from_be_bytes(take(input)?),
            first_slot: u16::from_be_bytes(take(input)?),
            pages: u16::from_be_bytes(take(input)?),
        })
    }

    fn write(self, output: &mut impl Write) -> io::Result<()> {
        let mut wire = [0; RUN_LEN];
        let (piece, tail) = wire.split_at_mut(4);
        let (slot, count) = tail.split_at_mut(2);
        piece.copy_from_slice(&self.piece.to_be_bytes());
        slot.copy_from_slice(&self.first_slot.to_be_bytes());
        count.copy_from_slice(&self.pages.to_be_bytes());
        output.write_all(&wire)
    }
}

/// The contents of one plaintext manifest part.
pub struct PageMap {
    pages: u32,
    digest: blake3::Hash,
    // Only the names part stores the other image's digest.
    content_digest: Option<blake3::Hash>,
    pieces: Vec<PieceRecord>,
    runs: Vec<PageRun>,
}

impl PageMap {
    /// Use `Some(content_digest)` for names or `None` for content.
    ///
    /// # Errors
    /// Refuses a noncanonical dictionary or runs, or an out-of-bounds map.
    pub fn new(
        pages: u32,
        digest: blake3::Hash,
        content_digest: Option<blake3::Hash>,
        pieces: Vec<PieceRecord>,
        runs: Vec<PageRun>,
    ) -> io::Result<Self> {
        check_pages(pages)?;
        check_piece_count(pages, pieces.len() as u64)?;
        check_pieces(pages, &pieces)?;
        check_run_count(pages, runs.len() as u64)?;
        check_runs(pages, &pieces, &runs)?;
        Ok(Self {
            pages,
            digest,
            content_digest,
            pieces,
            runs,
        })
    }

    #[must_use]
    pub fn kind(&self) -> MapKind {
        if self.content_digest.is_some() {
            MapKind::Names
        } else {
            MapKind::Content
        }
    }

    #[must_use]
    pub fn page_count(&self) -> u32 {
        self.pages
    }

    #[must_use]
    pub fn image_len(&self) -> u64 {
        u64::from(self.pages) * u64::from(PAGE_SIZE)
    }

    #[must_use]
    pub fn digest(&self) -> blake3::Hash {
        self.digest
    }

    #[must_use]
    pub fn content_digest(&self) -> blake3::Hash {
        self.content_digest.unwrap_or(self.digest)
    }

    #[must_use]
    pub fn pieces(&self) -> &[PieceRecord] {
        &self.pieces
    }

    #[must_use]
    pub fn runs(&self) -> &[PageRun] {
        &self.runs
    }

    pub(crate) fn placements(&self) -> io::Result<Vec<Vec<(u32, PageRun)>>> {
        let mut pieces = reserved(u32::try_from(self.pieces.len()).map_err(io::Error::other)?)?;
        pieces.resize_with(self.pieces.len(), Vec::new);
        let mut position = 0;
        for &run in &self.runs {
            let placements = pieces
                .get_mut(run.piece as usize)
                .ok_or_else(|| invalid("invalid piece placement"))?;
            placements.try_reserve(1).map_err(io::Error::other)?;
            placements.push((position, run));
            position += u32::from(run.pages);
        }
        Ok(pieces)
    }

    pub(crate) fn same_map(&self, other: &Self) -> bool {
        self.pages == other.pages
            && self.digest == other.digest
            && self.content_digest == other.content_digest
            && self.runs == other.runs
            && self.pieces.len() == other.pieces.len()
            && self
                .pieces
                .iter()
                .zip(&other.pieces)
                .all(|(a, b)| a.same_record(b))
    }

    pub(crate) fn encoded_len(&self) -> u64 {
        self.kind().header_len()
            + self.pieces.len() as u64 * PIECE_RECORD_LEN as u64
            + 4
            + self.runs.len() as u64 * RUN_LEN as u64
    }

    /// # Errors
    /// Refuses invalid or noncanonical maps, including trailing bytes.
    pub fn decode(bytes: &[u8], kind: MapKind) -> io::Result<Self> {
        Self::read(bytes, bytes.len() as u64, kind)
    }

    pub(super) fn read(mut input: impl Read, length: u64, kind: MapKind) -> io::Result<Self> {
        if !(kind.header_len()..=kind.max_plain_len()).contains(&length) {
            return Err(invalid("map length"));
        }
        if kind == MapKind::Names && u32::from_be_bytes(take(&mut input)?) != PAGE_SIZE {
            return Err(invalid("page size"));
        }
        let pages = u32::from_be_bytes(take(&mut input)?);
        check_pages(pages)?;
        let digest = blake3::Hash::from_bytes(take(&mut input)?);
        let content_digest = if kind == MapKind::Names {
            Some(blake3::Hash::from_bytes(take(&mut input)?))
        } else {
            None
        };
        let count = u32::from_be_bytes(take(&mut input)?);
        check_piece_count(pages, u64::from(count))?;
        let run_base = kind.header_len() + u64::from(count) * PIECE_RECORD_LEN as u64 + 4;
        if run_base > length {
            return Err(invalid("map length"));
        }
        let mut pieces = reserved(count)?;
        for _ in 0..count {
            pieces.push(PieceRecord::read(&mut input)?);
        }
        check_pieces(pages, &pieces)?;
        let count = u32::from_be_bytes(take(&mut input)?);
        check_run_count(pages, u64::from(count))?;
        if length != run_base + u64::from(count) * RUN_LEN as u64 {
            return Err(invalid("map length"));
        }
        let mut runs = reserved(count)?;
        // Only the runs are buffered here. The dictionary contains keys.
        let mut input = BufReader::new(input);
        for _ in 0..count {
            runs.push(PageRun::read(&mut input)?);
        }
        check_runs(pages, &pieces, &runs)?;
        Ok(Self {
            pages,
            digest,
            content_digest,
            pieces,
            runs,
        })
    }

    /// Write the unique encoding of these ordered records and runs.
    ///
    /// # Errors
    /// Returns an output I/O error.
    pub fn encode(&self, mut output: impl Write) -> io::Result<()> {
        if self.kind() == MapKind::Names {
            output.write_all(&PAGE_SIZE.to_be_bytes())?;
        }
        output.write_all(&self.pages.to_be_bytes())?;
        output.write_all(self.digest.as_bytes())?;
        if let Some(digest) = self.content_digest {
            output.write_all(digest.as_bytes())?;
        }
        let pieces = u32::try_from(self.pieces.len()).map_err(io::Error::other)?;
        output.write_all(&pieces.to_be_bytes())?;
        for piece in &self.pieces {
            piece.write(&mut output)?;
        }
        let runs = u32::try_from(self.runs.len()).map_err(io::Error::other)?;
        output.write_all(&runs.to_be_bytes())?;
        for run in &self.runs {
            run.write(&mut output)?;
        }
        Ok(())
    }
}

fn take<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn reserved<T>(count: u32) -> io::Result<Vec<T>> {
    let mut records = Vec::new();
    records
        .try_reserve_exact(usize::try_from(count).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    Ok(records)
}

fn check_pages(pages: u32) -> io::Result<()> {
    if !(1..=MAX_PAGES).contains(&pages) {
        return Err(invalid("page count"));
    }
    Ok(())
}

fn check_piece_count(pages: u32, count: u64) -> io::Result<()> {
    if !(1..=u64::from(max_pieces(pages))).contains(&count) {
        return Err(invalid("piece count"));
    }
    Ok(())
}

fn check_pieces(pages: u32, pieces: &[PieceRecord]) -> io::Result<()> {
    let mut previous = None;
    let mut total = 0;
    for piece in pieces {
        if previous.is_some_and(|hash| hash >= piece.hash.as_bytes()) {
            return Err(invalid("piece order"));
        }
        previous = Some(piece.hash.as_bytes());
        total += u64::from(piece.pages);
    }
    if total > 2 * u64::from(pages) {
        return Err(invalid("piece page limit"));
    }
    Ok(())
}

fn check_run_count(pages: u32, count: u64) -> io::Result<()> {
    if !(1..=u64::from(pages)).contains(&count) {
        return Err(invalid("map length"));
    }
    Ok(())
}

fn check_runs(pages: u32, pieces: &[PieceRecord], runs: &[PageRun]) -> io::Result<()> {
    let mut seen = reserved(u32::try_from(pieces.len()).map_err(io::Error::other)?)?;
    seen.resize(pieces.len(), false);
    let mut covered = 0;
    for run in runs {
        let index = usize::try_from(run.piece).map_err(io::Error::other)?;
        let piece = pieces.get(index).ok_or_else(|| invalid("piece index"))?;
        if run.pages == 0
            || u32::from(run.first_slot) + u32::from(run.pages) > u32::from(piece.pages)
        {
            return Err(invalid("run range"));
        }
        covered += u64::from(run.pages);
        *seen.get_mut(index).ok_or_else(|| invalid("piece index"))? = true;
    }
    if covered != u64::from(pages) {
        return Err(invalid("run coverage"));
    }
    if !seen.iter().all(|&used| used) {
        return Err(invalid("unused piece"));
    }
    Ok(())
}
