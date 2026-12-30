//! The compressed, zero-padded plaintext of a manifest part, piece or export.

use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, Write},
    path::Path,
};

use super::{
    compression::{HEADER_MAX, LEVEL, check_header},
    padding::padme,
    sealed_stream::{self, StagedPlaintext, StreamLength, invalid, require_end, staging_file},
};

struct InnerLength {
    coded: u64,
    padded: u64,
}

impl InnerLength {
    fn new(coded: u64) -> io::Result<Self> {
        let end = 8u64
            .checked_add(coded)
            .ok_or_else(|| invalid("inner frame length overflows"))?;
        Ok(Self {
            coded,
            padded: padme(end)?,
        })
    }

    fn padding(&self) -> u64 {
        self.padded - 8 - self.coded
    }
}

/// A complete inner frame ready to seal. Compression is staged because its
/// length comes before its bytes.
pub struct InnerFrame {
    compressed: File,
    length: InnerLength,
}

impl InnerFrame {
    /// Compress into a private anonymous file in `scratch`.
    ///
    /// # Errors
    /// Returns an error if compression or scratch I/O fails.
    pub fn compress(mut input: impl Read, scratch: &Path) -> io::Result<Self> {
        Self::compress_with(scratch, |output| io::copy(&mut input, output).map(|_| ()))
    }

    pub(super) fn compress_with(
        scratch: &Path,
        write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut encoder = zstd::stream::write::Encoder::new(staging_file(scratch)?, LEVEL)?;
        encoder.window_log(21)?;
        write(&mut encoder)?;
        let mut compressed = encoder.finish()?;
        let length = InnerLength::new(compressed.stream_position()?)?;
        compressed.rewind()?;
        Ok(Self { compressed, length })
    }

    #[must_use]
    pub const fn framed_len(&self) -> u64 {
        self.length.padded
    }

    /// Stream the length, compressed bytes and zero padding in order.
    #[must_use]
    pub fn into_reader(self) -> impl Read {
        io::Cursor::new(self.length.coded.to_be_bytes())
            .chain(self.compressed)
            .chain(io::repeat(0).take(self.length.padding()))
    }

    /// Check the framed limit before opening, then decompress the authenticated
    /// stream into private staging for the enclosing object's checks. Both
    /// staging files are in `scratch`.
    ///
    /// # Errors
    /// Refuses lengths outside the supplied limits, invalid tags, noncanonical
    /// padding, and invalid, truncated or concatenated zstd frames.
    pub fn open(
        input: impl Read,
        length: StreamLength,
        key: &[u8; 32],
        aad: &[u8],
        framed_limit: u64,
        output_limit: u64,
        scratch: &Path,
    ) -> io::Result<StagedPlaintext> {
        if length.plain() > framed_limit {
            return Err(invalid("inner frame exceeds its limit"));
        }
        let (file, plain_len) = sealed_stream::open(input, length, key, aad, scratch)?.into_parts();
        Self::decode(file, plain_len, output_limit, scratch)
    }

    pub(super) fn decode(
        mut input: impl Read,
        length: u64,
        output_limit: u64,
        scratch: &Path,
    ) -> io::Result<StagedPlaintext> {
        let mut prefix = [0; 8];
        input.read_exact(&mut prefix)?;
        let extent = InnerLength::new(u64::from_be_bytes(prefix))?;
        if extent.padded != length {
            return Err(invalid("invalid padded inner frame length"));
        }

        StagedPlaintext::write_with(scratch, |output| {
            inflate((&mut input).take(extent.coded), output, output_limit)?;
            let mut padding = (&mut input).take(extent.padding());
            let mut buffer = [0; 4096];
            while padding.limit() != 0 {
                let count = padding.read(&mut buffer)?;
                if count == 0 || buffer.iter().take(count).any(|&byte| byte != 0) {
                    return Err(invalid("invalid inner frame padding"));
                }
            }
            require_end(input)
        })
    }
}

fn inflate<R: Read>(
    mut compressed: io::Take<R>,
    mut output: impl Write,
    limit: u64,
) -> io::Result<()> {
    let head_len =
        usize::try_from(compressed.limit().min(HEADER_MAX as u64)).map_err(io::Error::other)?;
    let mut header = [0; HEADER_MAX];
    let header = header
        .get_mut(..head_len)
        .ok_or_else(|| invalid("invalid zstd header length"))?;
    compressed.read_exact(header)?;
    check_header(header, limit)?;

    let input = BufReader::new(io::Cursor::new(&*header).chain(compressed));
    let mut decoder = zstd::stream::read::Decoder::with_buffer(input)?.single_frame();
    decoder.window_log_max(crate::utils::sealing::WINDOW_LOG_MAX)?;
    io::copy(&mut (&mut decoder).take(limit), &mut output)?;
    require_end(&mut decoder)?;

    let trailing = decoder.finish();
    if !trailing.buffer().is_empty() || trailing.into_inner().into_inner().1.limit() != 0 {
        return Err(invalid("bytes follow the zstd frame"));
    }
    Ok(())
}
