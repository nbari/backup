//! Length-delimited ChaCha20-Poly1305 frames.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag, aead::inout::InOutBuf};
use zeroize::Zeroizing;

use crate::utils::sealing::{FRAME_LEN, SEALED_FRAME_LEN};

use super::{
    sign::BackupId,
    tree::{DestinationId, ExportId, Generation},
};

const TAG_LEN: usize = SEALED_FRAME_LEN - FRAME_LEN;
const FRAME: u64 = FRAME_LEN as u64;
const SEALED_FRAME: u64 = SEALED_FRAME_LEN as u64;
const TAG: u64 = TAG_LEN as u64;

/// The per-frame context for objects other than chunk encodings.
pub enum StreamContext<'a> {
    NamesManifest(&'a BackupId, &'a DestinationId, Generation),
    ContentManifest(&'a BackupId, &'a DestinationId, Generation),
    Piece(&'a BackupId),
    Export(&'a BackupId, &'a ExportId),
}

impl StreamContext<'_> {
    #[must_use]
    pub fn associated_data(&self) -> Vec<u8> {
        match self {
            Self::NamesManifest(backup, destination, generation) => [
                b"backup 1 manifest names".as_slice(),
                backup.as_bytes(),
                destination.as_bytes(),
                &generation.get().to_be_bytes(),
            ]
            .concat(),
            Self::ContentManifest(backup, destination, generation) => [
                b"backup 1 manifest content".as_slice(),
                backup.as_bytes(),
                destination.as_bytes(),
                &generation.get().to_be_bytes(),
            ]
            .concat(),
            Self::Piece(backup) => [b"backup 1 piece".as_slice(), backup.as_bytes()].concat(),
            Self::Export(backup, export) => [
                b"backup 1 export".as_slice(),
                backup.as_bytes(),
                export.as_bytes(),
            ]
            .concat(),
        }
    }
}

/// A checked extent for one complete stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamLength {
    plain: u64,
    sealed: u64,
}

impl StreamLength {
    /// # Errors
    /// Refuses a length whose framing would overflow.
    pub fn from_plain(plain: u64) -> io::Result<Self> {
        let tags = plain.div_ceil(FRAME).max(1) * TAG;
        let sealed = plain
            .checked_add(tags)
            .ok_or_else(|| invalid("sealed stream length overflows"))?;
        Ok(Self { plain, sealed })
    }

    /// # Errors
    /// Refuses a short tag or an empty frame following another frame.
    pub fn from_sealed(sealed: u64) -> io::Result<Self> {
        let frames = sealed.div_ceil(SEALED_FRAME).max(1);
        let last = sealed - (frames - 1) * SEALED_FRAME;
        if last < TAG || (last == TAG && frames > 1) {
            return Err(invalid("invalid sealed stream extent"));
        }
        Ok(Self {
            plain: sealed - frames * TAG,
            sealed,
        })
    }

    #[must_use]
    pub const fn plain(self) -> u64 {
        self.plain
    }

    #[must_use]
    pub const fn sealed(self) -> u64 {
        self.sealed
    }
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn require_end(mut input: impl Read) -> io::Result<()> {
    loop {
        match input.read(&mut [0]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid("bytes follow the expected extent")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&(*key).into())
}

pub(super) fn nonce(index: u64, last: bool) -> Nonce {
    let mut nonce = Nonce::default();
    let (_, tail) = nonce.split_at_mut(3);
    let (counter, flag) = tail.split_at_mut(8);
    counter.copy_from_slice(&index.to_be_bytes());
    flag.fill(u8::from(last));
    nonce
}

pub(super) fn seal_frame(
    cipher: &ChaCha20Poly1305,
    aad: &[u8],
    index: u64,
    last: bool,
    bytes: &mut [u8],
) -> io::Result<Tag> {
    cipher
        .encrypt_inout_detached(&nonce(index, last), aad, bytes.into())
        .map_err(|_| invalid("frame sealing failed"))
}

pub(super) fn open_frame(
    cipher: &ChaCha20Poly1305,
    aad: &[u8],
    index: u64,
    last: bool,
    bytes: InOutBuf<'_, '_, u8>,
    tag: &[u8; TAG_LEN],
) -> io::Result<()> {
    cipher
        .decrypt_inout_detached(&nonce(index, last), aad, bytes, &(*tag).into())
        .map_err(|_| invalid("frame authentication failed"))
}

/// Seal one complete input under a key reserved for this stream. The caller
/// discards the output on failure, including an input longer than declared.
///
/// # Errors
/// Returns an error for a wrong length, I/O failure or encryption failure.
pub fn seal(
    mut input: impl Read,
    mut output: impl Write,
    length: StreamLength,
    key: &[u8; 32],
    aad: &[u8],
) -> io::Result<()> {
    let cipher = cipher(key);
    let mut frame = Zeroizing::new(vec![0; SEALED_FRAME_LEN]);
    for index in 0..length.plain.div_ceil(FRAME).max(1) {
        let remaining = length.plain - index * FRAME;
        let count = usize::try_from(remaining.min(FRAME)).map_err(io::Error::other)?;
        let (bytes, rest) = frame.split_at_mut(count);
        input.read_exact(bytes)?;
        let last = remaining <= FRAME;
        if last {
            require_end(&mut input)?;
        }
        let tag = seal_frame(&cipher, aad, index, last, bytes)?;
        rest.first_chunk_mut::<TAG_LEN>()
            .ok_or_else(|| invalid("missing tag buffer"))?
            .copy_from_slice(&tag);
        output.write_all(
            frame
                .get(..count + TAG_LEN)
                .ok_or_else(|| invalid("invalid frame buffer"))?,
        )?;
    }
    Ok(())
}

/// Open a complete stream into a private anonymous file. No earlier frame
/// becomes available if any frame or the extent fails verification.
///
/// # Errors
/// Returns an error for a wrong length, I/O failure or invalid tag.
pub fn open(
    mut input: impl Read,
    length: StreamLength,
    key: &[u8; 32],
    aad: &[u8],
) -> io::Result<StagedPlaintext> {
    let cipher = cipher(key);
    StagedPlaintext::write_with(|output| {
        let mut frame = Zeroizing::new(vec![0; SEALED_FRAME_LEN]);
        let frames = length.sealed.div_ceil(SEALED_FRAME);
        for index in 0..frames {
            let remaining = length.sealed - index * SEALED_FRAME;
            let count = usize::try_from(remaining.min(SEALED_FRAME)).map_err(io::Error::other)?;
            let sealed = frame
                .get_mut(..count)
                .ok_or_else(|| invalid("invalid frame buffer"))?;
            input.read_exact(sealed)?;
            let (bytes, tag) = sealed
                .split_last_chunk_mut::<TAG_LEN>()
                .ok_or_else(|| invalid("missing frame tag"))?;
            open_frame(&cipher, aad, index, index + 1 == frames, bytes.into(), tag)?;
            output.write_all(bytes)?;
        }
        require_end(&mut input)
    })
}

/// Authenticated frames awaiting the checks of their enclosing object.
/// Dropping this value discards the staging file.
pub struct StagedPlaintext {
    file: File,
    length: u64,
}

impl StagedPlaintext {
    pub(super) fn write_with(write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<Self> {
        let mut file = tempfile::tempfile()?;
        write(&mut file)?;
        let length = file.stream_position()?;
        file.rewind()?;
        Ok(Self { file, length })
    }

    pub(super) fn into_parts(self) -> (File, u64) {
        (self.file, self.length)
    }

    /// The callback checks the complete staged plaintext. The reader for
    /// general use is available after the check succeeds.
    ///
    /// # Errors
    /// Returns the check or rewind error and discards the staging file.
    pub fn verify(
        mut self,
        check: impl FnOnce(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<File> {
        check(&mut self.file)?;
        self.file.rewind()?;
        Ok(self.file)
    }
}
