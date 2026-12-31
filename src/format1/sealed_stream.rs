//! Length-delimited ChaCha20-Poly1305 frames.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag, aead::inout::InOutBuf};
use zeroize::Zeroizing;

pub(crate) const FRAME_LEN: usize = 64 * 1024;
pub(crate) const SEALED_FRAME_LEN: usize = FRAME_LEN + 16;

use super::{
    Result,
    random::{self, PieceSealer},
    sign::BackupId,
    text::WriterCredential,
    tree::{
        ContentManifestKey, DestinationId, Epoch, ExportId, Generation, ManifestSalt,
        NamesManifestKey,
    },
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
pub(super) fn seal(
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

impl PieceSealer {
    /// Seal a piece, spending its key even if sealing fails. Discard any
    /// partial output and draw a new key for a fresh sealing attempt.
    ///
    /// ```compile_fail,E0382
    /// # use std::io;
    /// # use backup::format1::{random::PieceSealer, sealed_stream::StreamLength, sign::BackupId};
    /// # fn retry(key: PieceSealer, backup: &BackupId, length: StreamLength) {
    /// let _ = key.seal(&b"a"[..], io::sink(), length, backup);
    /// let _ = key.seal(&b"b"[..], io::sink(), length, backup);
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns an error for a wrong length, I/O failure or encryption failure.
    pub fn seal(
        self,
        input: impl Read,
        output: impl Write,
        length: StreamLength,
        backup: &BackupId,
    ) -> io::Result<()> {
        seal(
            input,
            output,
            length,
            self.bytes(),
            &StreamContext::Piece(backup).associated_data(),
        )
    }
}

/// Fresh material for one names part, created by [`WriterCredential::new_manifest`].
///
/// ```compile_fail,E0599
/// # use backup::format1::sealed_stream::NamesManifestSealer;
/// # fn duplicate(names: NamesManifestSealer) {
/// let _ = names.clone();
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::{sealed_stream::NamesManifestSealer, tree::NamesManifestKey};
/// # fn recreate(key: NamesManifestKey, aad: Vec<u8>) {
/// let _ = NamesManifestSealer { key, aad };
/// # }
/// ```
pub struct NamesManifestSealer {
    key: NamesManifestKey,
    aad: Vec<u8>,
}

impl NamesManifestSealer {
    /// Seal a names part, spending its key even if sealing fails.
    ///
    /// ```compile_fail,E0382
    /// # use backup::format1::sealed_stream::{NamesManifestSealer, StreamLength};
    /// # fn retry(names: NamesManifestSealer, length: StreamLength) {
    /// let _ = names.seal(&b"a"[..], std::io::sink(), length);
    /// let _ = names.seal(&b"b"[..], std::io::sink(), length);
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns an error for a wrong length, I/O failure or encryption failure.
    pub fn seal(
        self,
        input: impl Read,
        output: impl Write,
        length: StreamLength,
    ) -> io::Result<()> {
        seal(input, output, length, self.key.bytes(), &self.aad)
    }
}

/// Fresh material for one content part, created by [`WriterCredential::new_manifest`].
///
/// ```compile_fail,E0599
/// # use backup::format1::sealed_stream::ContentManifestSealer;
/// # fn duplicate(content: ContentManifestSealer) {
/// let _ = content.clone();
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::{sealed_stream::ContentManifestSealer, tree::ContentManifestKey};
/// # fn recreate(key: ContentManifestKey, aad: Vec<u8>) {
/// let _ = ContentManifestSealer { key, aad };
/// # }
/// ```
pub struct ContentManifestSealer {
    key: ContentManifestKey,
    aad: Vec<u8>,
}

impl ContentManifestSealer {
    /// Seal a content part, spending its key even if sealing fails.
    ///
    /// ```compile_fail,E0382
    /// # use backup::format1::sealed_stream::{ContentManifestSealer, StreamLength};
    /// # fn retry(content: ContentManifestSealer, length: StreamLength) {
    /// let _ = content.seal(&b"a"[..], std::io::sink(), length);
    /// let _ = content.seal(&b"b"[..], std::io::sink(), length);
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns an error for a wrong length, I/O failure or encryption failure.
    pub fn seal(
        self,
        input: impl Read,
        output: impl Write,
        length: StreamLength,
    ) -> io::Result<()> {
        seal(input, output, length, self.key.bytes(), &self.aad)
    }
}

impl WriterCredential {
    /// Draw one salt for both parts of a manifest and bind their sealers to
    /// this backup, destination and generation. Store the returned salt in
    /// the manifest. If either part fails, discard both and draw a new pair.
    ///
    /// # Errors
    /// Returns an error if randomness or key derivation fails.
    pub fn new_manifest(
        &self,
        epoch: Epoch,
        destination: &DestinationId,
        generation: Generation,
    ) -> Result<(ManifestSalt, NamesManifestSealer, ContentManifestSealer)> {
        let salt = random::manifest_salt()?;
        let (names, content) = self.manifest_keys(epoch, destination, generation, &salt)?;
        let backup = self.backup();
        Ok((
            salt,
            NamesManifestSealer {
                key: names,
                aad: StreamContext::NamesManifest(backup, destination, generation)
                    .associated_data(),
            },
            ContentManifestSealer {
                key: content,
                aad: StreamContext::ContentManifest(backup, destination, generation)
                    .associated_data(),
            },
        ))
    }
}

/// Open a complete stream into a private anonymous file in `scratch`. No
/// earlier frame becomes available if any frame or the extent fails verification.
///
/// # Errors
/// Returns an error for a wrong length, I/O failure or invalid tag.
pub fn open(
    mut input: impl Read,
    length: StreamLength,
    key: &[u8; 32],
    aad: &[u8],
    scratch: &Path,
) -> io::Result<StagedPlaintext> {
    let cipher = cipher(key);
    StagedPlaintext::write_with(scratch, |output| {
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
    pub(super) fn write_with(
        scratch: &Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut file = staging_file(scratch)?;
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

pub(super) fn staging_file(scratch: &Path) -> io::Result<File> {
    // The caller chooses where to keep private data and can put large stages
    // on disk when the system temporary directory is backed by RAM.
    tempfile::tempfile_in(scratch)
}
