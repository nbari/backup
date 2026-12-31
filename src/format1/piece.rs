//! Format 1 catalog pieces.

use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

use super::{
    inner_frame::InnerFrame,
    page_map::{MAX_PIECE_LEN, PAGE_SIZE, PIECE_HEADER_LEN, PieceRecord},
    random::{self, PieceKey},
    sealed_stream::{StreamContext, StreamLength, invalid},
    sign::BackupId,
};

const MAGIC: &[u8] = b"backupP\0";
const HEADER: &[u8] = b"backupP\0\x03";
const _: () = assert!(HEADER.len() as u64 == PIECE_HEADER_LEN);

pub(crate) fn seal(
    plain: &[u8],
    backup: &BackupId,
    scratch: &Path,
) -> io::Result<(PieceRecord, Vec<u8>)> {
    let count = plain.len() / PAGE_SIZE as usize;
    if !(1..=usize::from(super::page_map::MAX_PIECE_PAGES)).contains(&count)
        || !plain.len().is_multiple_of(PAGE_SIZE as usize)
    {
        return Err(invalid("piece page count"));
    }
    let frame = InnerFrame::compress(plain, scratch)?;
    let length = StreamLength::from_plain(frame.framed_len())?;
    let total = PIECE_HEADER_LEN + length.sealed();
    if total > MAX_PIECE_LEN {
        return Err(invalid("piece extent"));
    }
    let sealer = random::piece_key().map_err(io::Error::other)?;
    let key = PieceKey::parse(sealer.expose_secret()).map_err(io::Error::other)?;
    let mut stored = Vec::with_capacity(usize::try_from(total).map_err(io::Error::other)?);
    stored.write_all(HEADER)?;
    sealer.seal(frame.into_reader(), &mut stored, length, backup)?;
    let record = PieceRecord::new(
        blake3::hash(&stored),
        total,
        u16::try_from(count).map_err(io::Error::other)?,
        key,
    )?;
    Ok((record, stored))
}

impl PieceRecord {
    /// Authenticate and decompress the exact stored piece into private scratch.
    ///
    /// # Errors
    /// Refuses inconsistent length, hash, framing, authentication or page count.
    pub fn open_piece(&self, stored: &[u8], backup: &BackupId, scratch: &Path) -> io::Result<File> {
        self.verify_bytes(stored)?;
        let body = stored
            .strip_prefix(MAGIC)
            .ok_or_else(|| invalid("piece magic"))?
            .strip_prefix(&[3])
            .ok_or_else(|| invalid("piece format"))?;
        let length = StreamLength::from_sealed(body.len() as u64)?;
        let output = u64::from(self.pages()) * u64::from(PAGE_SIZE);
        let (file, len) = InnerFrame::open(
            body,
            length,
            self.key().bytes(),
            &StreamContext::Piece(backup).associated_data(),
            MAX_PIECE_LEN,
            output,
            scratch,
        )?
        .into_parts();
        if len != output {
            return Err(invalid("piece page count"));
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use anyhow::{Context as _, Result};

    use super::*;

    #[test]
    fn checks_piece_header_binding_and_exact_page_count() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let backup = BackupId::parse(&[4; 32])?;
        let page = [3; PAGE_SIZE as usize];
        let (record, mut wire) = seal(&page, &backup, dir.path())?;
        let mut reopened = Vec::new();
        record
            .open_piece(&wire, &backup, dir.path())?
            .read_to_end(&mut reopened)?;
        assert_eq!(reopened, page);
        assert!(
            seal(
                page.get(1..).context("Missing partial page")?,
                &backup,
                dir.path()
            )
            .is_err()
        );
        assert!(
            record
                .open_piece(&wire, &BackupId::parse(&[5; 32])?, dir.path())
                .is_err()
        );

        let wrong_count =
            PieceRecord::new(record.hash(), record.length(), 2, record.key().clone())?;
        let error = wrong_count
            .open_piece(&wire, &backup, dir.path())
            .err()
            .context("Wrong piece page count accepted")?;
        assert_eq!(error.to_string(), "piece page count");

        *wire.first_mut().context("Missing header")? ^= 1;
        let wrong_header = PieceRecord::new(
            blake3::hash(&wire),
            record.length(),
            1,
            record.key().clone(),
        )?;
        let error = wrong_header
            .open_piece(&wire, &backup, dir.path())
            .err()
            .context("Invalid piece header accepted")?;
        assert_eq!(error.to_string(), "piece magic");
        Ok(())
    }
}
