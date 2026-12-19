//! Content blobs as streams: sealed and opened a frame at a time, so that the
//! memory a blob takes does not grow with the content.
//!
//! Blob version 2 is `version ‖ codec ‖ frame ‖ … ‖ last frame`. The content
//! is compressed as a stream, the compressed bytes are cut into frames of
//! [`FRAME_LEN`] bytes, and each frame is sealed on its own with
//! ChaCha20-Poly1305 under the content key (ciphertext, then its 16-byte tag).
//! The nonce of a frame is its number, counted from zero, as 11 bytes
//! big-endian, followed by one byte that is 1 for the last frame and 0 for the
//! others; the associated data of every frame is `content_id ‖ version ‖
//! codec`. This is the STREAM construction as `age` uses it.
//!
//! A content key seals one blob and is never used again, so the frame numbers
//! are nonces that do not repeat under a key, and no nonce is stored. The last
//! frame is the only one that may be shorter than the others, and it is empty
//! only when the content is: there is one encoding of a content under a key.
//! Frames that are left out, repeated or reordered do not open (their number
//! is in the nonce), a blob that is cut short at a frame does not open (the
//! frame that ends it was not sealed as the last), and neither does a frame of
//! another content or with another codec (the associated data).
//!
//! The compressed bytes are one zstd frame, whole and with nothing after it,
//! made without a dictionary and with a window of no more than
//! 2^[`WINDOW_LOG_MAX`] bytes: a blob that needs more to be opened is refused.
//!
//! What a frame gives is released as soon as that frame is authentic, before
//! the last frame is seen: whoever opens a blob keeps what comes out apart
//! until [`Opener::finish`] has returned. Until then it is the beginning of
//! the content, not known to be all of it.
//!
//! Version 1 (`version ‖ codec ‖ nonce ‖ ciphertext`, sealed in one piece) is
//! not read: it can only be opened whole in memory. The catalogs that could
//! hold such blobs (format 4 and earlier) are not opened either.

use super::crypto::{
    CODEC_RAW, CODEC_ZSTD, ZSTD_LEVEL, cipher_for, content_aad, encrypt, generate_file_key,
    nonce_from,
};
use anyhow::{Result, anyhow};
use chacha20poly1305::{
    ChaCha20Poly1305, Tag,
    aead::{Aead, AeadInOut, Payload},
};
use std::io::{self, Write};
use x25519_dalek::PublicKey;
use zeroize::{Zeroize, Zeroizing};
use zstd::stream::raw::{CParameter, DParameter, InBuffer, Operation, OutBuffer};

/// How many bytes of compressed content a frame seals. Part of blob version 2:
/// another length is another version.
pub const FRAME_LEN: usize = 64 * 1024;
/// The length of the tag that ends a sealed frame.
pub(super) const TAG_LEN: usize = 16;
/// A sealed frame at its longest.
pub(crate) const SEALED_FRAME_LEN: usize = FRAME_LEN + TAG_LEN;
/// The blob that is sealed in frames.
pub(super) const VERSION_FRAMED: u8 = 2;
/// `version ‖ codec`.
const HEADER_LEN: usize = 2;
/// The window the compression of a version 2 blob works with: 2 MiB, as a
/// power of two.
const WINDOW_LOG: u32 = 21;
/// The largest window a blob may ask for to be opened: 8 MiB, as a power of
/// two. Part of blob version 2.
pub const WINDOW_LOG_MAX: u32 = 23;
/// What a zstd frame begins with.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// The key a blob was sealed under, wrapped to the backup's public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WrappedKey {
    /// `0x02 ‖ nonce(12) ‖ ciphertext(48)`.
    pub wrapped: Vec<u8>,
    /// The ephemeral public key that is needed to unwrap it.
    pub ephemeral_public_key: [u8; 32],
}

/// The nonce of the frame with the number `counter`.
fn frame_nonce(counter: u64, last: bool) -> Result<chacha20poly1305::Nonce> {
    let mut nonce = [0_u8; 12];
    // Eleven bytes of counter, of which the first three stay zero, and the flag.
    for (slot, byte) in nonce.iter_mut().skip(3).zip(counter.to_be_bytes()) {
        *slot = byte;
    }
    if let Some(flag) = nonce.last_mut() {
        *flag = u8::from(last);
    }

    nonce_from(&nonce)
}

fn failed(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn seal_frame(
    cipher: &ChaCha20Poly1305,
    aad: &[u8],
    counter: u64,
    last: bool,
    payload: &mut [u8],
) -> io::Result<Tag> {
    let nonce = frame_nonce(counter, last).map_err(io::Error::other)?;
    cipher
        .encrypt_inout_detached(&nonce, aad, payload.into())
        .map_err(|_| failed("content encryption failed"))
}

/// Make space for frame tags from the end so a whole chunk never needs a
/// second encoding buffer. The input holds the payload without its header.
pub(super) fn seal_chunk_frames(
    mut payload: Vec<u8>,
    header: [u8; HEADER_LEN],
    key: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = cipher_for(key)?;
    let len = payload.len();
    let count = len.div_ceil(FRAME_LEN).max(1);
    payload.resize(HEADER_LEN + len + count * TAG_LEN, 0);
    for counter in (0..count).rev() {
        let start = counter * FRAME_LEN;
        let end = len.min(start + FRAME_LEN);
        let dest = HEADER_LEN + counter * SEALED_FRAME_LEN;
        let tag_at = dest + end - start;
        payload.copy_within(start..end, dest);
        let frame = payload
            .get_mut(dest..tag_at + TAG_LEN)
            .ok_or_else(|| failed("invalid chunk frame bounds"))?;
        let (bytes, tag) = frame.split_at_mut(end - start);
        tag.copy_from_slice(&seal_frame(
            &cipher,
            aad,
            u64::try_from(counter)?,
            counter + 1 == count,
            bytes,
        )?);
    }
    payload
        .first_chunk_mut::<HEADER_LEN>()
        .ok_or_else(|| failed("missing chunk header"))?
        .copy_from_slice(&header);
    Ok(payload)
}

/// Cuts what is written to it into frames and seals each to `out`, under
/// `key`, with the same associated data for every frame. Blobs and the
/// export envelope share it: each gives its own key and associated data.
pub(crate) struct Frames<W: Write> {
    out: W,
    cipher: ChaCha20Poly1305,
    aad: Vec<u8>,
    counter: u64,
    /// The frame that is being filled. A full one is sealed only when more
    /// comes, because the last frame is sealed as such.
    pending: Zeroizing<Vec<u8>>,
}

impl<W: Write> Frames<W> {
    fn new(out: W, key: &[u8; 32], aad: Vec<u8>) -> Result<Self> {
        Ok(Self {
            out,
            cipher: cipher_for(key)?,
            aad,
            counter: 0,
            pending: Zeroizing::new(Vec::with_capacity(FRAME_LEN)),
        })
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let mut frame = Vec::with_capacity(self.pending.len() + TAG_LEN);
        frame.extend_from_slice(&self.pending);
        let tag = seal_frame(&self.cipher, &self.aad, self.counter, last, &mut frame)?;
        frame.extend_from_slice(&tag);
        self.out.write_all(&frame)?;
        self.pending.zeroize();
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| failed("a blob has no more frames than a counter counts"))?;

        Ok(())
    }

    /// Seal what is left as the last frame, and give the writer back.
    pub(crate) fn finish(mut self) -> io::Result<W> {
        self.seal(true)?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Frames<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.pending.len() == FRAME_LEN {
            self.seal(false)?;
        }
        let room = FRAME_LEN.saturating_sub(self.pending.len());
        let (now, _) = bytes
            .split_at_checked(bytes.len().min(room))
            .unwrap_or((bytes, &[]));
        self.pending.extend_from_slice(now);

        Ok(now.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // A frame that is not full yet stays: it is sealed when it is, or as
        // the last one.
        self.out.flush()
    }
}

/// A stream compressed as one zstd frame (the level and window of blob
/// version 2), cut into frames sealed under `key` with `aad`, to `out`.
/// Ending it takes two steps: the compression's `finish`, then the frames'.
///
/// # Errors
/// Returns an error if the key is not a key or the compression cannot be set
/// up.
pub(crate) fn compressed_frames<W: Write>(
    out: W,
    key: &[u8; 32],
    aad: Vec<u8>,
) -> Result<zstd::stream::write::Encoder<'static, Frames<W>>> {
    let mut encoder = zstd::stream::write::Encoder::new(Frames::new(out, key, aad)?, ZSTD_LEVEL)
        .map_err(|err| anyhow!("compression failed: {err}"))?;
    encoder
        .set_parameter(CParameter::WindowLog(WINDOW_LOG))
        .map_err(|err| anyhow!("compression failed: {err}"))?;
    Ok(encoder)
}

/// Opens what [`compressed_frames`] sealed under `key` with `aad`, into
/// `out`: the frames, then the one zstd frame they hold, with a window of no
/// more than 2^[`WINDOW_LOG_MAX`] bytes.
pub(crate) fn compressed_unframer<W: Write>(
    out: W,
    key: &[u8; 32],
    aad: Vec<u8>,
) -> io::Result<Unframer<W>> {
    Unframer::new(out, key, aad, CODEC_ZSTD, WINDOW_LOG_MAX, None)
}

/// Associated data for the version 2 envelope's wrapped key. The label is
/// part of the published catalog format.
pub(crate) fn wrapped_key_context(content_id: &str) -> Vec<u8> {
    let label = b"backup:content-key:v1:";
    let mut aad = Vec::with_capacity(label.len() + content_id.len());
    aad.extend_from_slice(label);
    aad.extend_from_slice(content_id.as_bytes());
    aad
}

/// Seals the content that is written to it into a version 2 blob: compressed,
/// cut into frames, each frame sealed under a key that is made for this blob.
/// [`Sealer::finish`] ends the blob and gives the key, wrapped to each
/// recipient.
pub struct Sealer<W: Write> {
    encoder: zstd::stream::write::Encoder<'static, Frames<W>>,
    key: Zeroizing<[u8; 32]>,
    content_id: String,
}

impl<W: Write> Sealer<W> {
    /// Begin a blob of the content `content_id` in `out`.
    ///
    /// # Errors
    /// Returns an error if `out` cannot be written to or the compression
    /// cannot be set up.
    pub fn new(out: W, content_id: &str) -> Result<Self> {
        Self::with_key(out, generate_file_key(), content_id)
    }

    /// [`Sealer::new`] under a given key, which must not seal anything else.
    fn with_key(mut out: W, key: Zeroizing<[u8; 32]>, content_id: &str) -> Result<Self> {
        out.write_all(&[VERSION_FRAMED, CODEC_ZSTD])?;
        let encoder = compressed_frames(
            out,
            &key,
            content_aad(content_id, VERSION_FRAMED, CODEC_ZSTD),
        )?;

        Ok(Self {
            encoder,
            key,
            content_id: content_id.to_string(),
        })
    }

    /// End the blob: what is left is sealed as its last frame. Gives back the
    /// writer, which has the whole blob now, and the key of the blob wrapped
    /// to each of the `recipients`, in their order. Every wrap has the same
    /// associated data; each has its own ephemeral key.
    ///
    /// # Errors
    /// Returns an error if the end of the blob cannot be compressed, sealed or
    /// written, or if the key cannot be wrapped to one of the recipients.
    pub fn finish(self, recipients: &[PublicKey]) -> Result<(W, Vec<WrappedKey>)> {
        let frames = self
            .encoder
            .finish()
            .map_err(|err| anyhow!("compression failed: {err}"))?;
        let out = frames.finish()?;
        let aad = wrapped_key_context(&self.content_id);
        let keys = recipients
            .iter()
            .map(|recipient| {
                let (wrapped, ephemeral_public_key) = encrypt(&self.key, recipient, &aad)?;
                Ok(WrappedKey {
                    wrapped,
                    ephemeral_public_key,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((out, keys))
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.encoder.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.encoder.flush()
    }
}

/// Decompresses the one zstd frame that is written to it, into `out`.
struct Inflate<W: Write> {
    out: W,
    decoder: zstd::stream::raw::Decoder<'static>,
    /// What the decoder gives at a time.
    buffer: Zeroizing<Vec<u8>>,
    /// The beginning of the frame, until its header is whole and was looked
    /// at; then `None`.
    head: Option<Zeroizing<Vec<u8>>>,
    /// The frame ended: nothing may follow.
    ended: bool,
    window_log: u32,
    max_size: Option<usize>,
}

impl<W: Write> Inflate<W> {
    fn new(out: W, window_log: u32, max_size: Option<usize>) -> io::Result<Self> {
        let mut decoder = zstd::stream::raw::Decoder::new()?;
        decoder.set_parameter(DParameter::WindowLogMax(window_log))?;

        Ok(Self {
            out,
            decoder,
            buffer: Zeroizing::new(Vec::with_capacity(
                zstd::stream::write::Decoder::<W>::recommended_input_size(),
            )),
            head: Some(Zeroizing::new(Vec::with_capacity(FRAME_HEADER_MAX))),
            ended: false,
            window_log,
            max_size,
        })
    }

    /// Nothing reaches the decoder before the header of the frame is whole
    /// and says what a blob may say: the decoder does not ask everything of
    /// a frame on every way it reads one.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(mut head) = self.head.take() else {
            return self.inflate(bytes);
        };
        head.extend_from_slice(bytes);
        match declared_header(&head)? {
            None => {
                self.head = Some(head);
                Ok(())
            }
            Some((window, _)) if window > 1 << self.window_log => Err(failed(
                "the zstd frame asks for a window larger than allowed",
            )),
            Some((_, size)) => {
                if let (Some(size), Some(max)) = (size, self.max_size)
                    && size > u64::try_from(max).map_err(io::Error::other)?
                {
                    return Err(failed(
                        "the zstd frame declares more than the recorded length",
                    ));
                }
                self.inflate(&head)
            }
        }
    }

    fn inflate(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut input = InBuffer::around(bytes);
        loop {
            if self.ended {
                return if input.pos() < bytes.len() {
                    Err(failed("something follows the compressed content"))
                } else {
                    Ok(())
                };
            }
            self.buffer.clear();
            let mut output = OutBuffer::around(&mut *self.buffer);
            let hint = self.decoder.run(&mut input, &mut output)?;
            // A full buffer may have more behind it.
            let full = output.pos() == output.capacity();
            self.out.write_all(&self.buffer)?;
            if hint == 0 {
                self.ended = true;
            } else if input.pos() == bytes.len() && !full {
                return Ok(());
            }
        }
    }

    /// The writer, once the frame has ended.
    fn finish(self) -> io::Result<W> {
        if !self.ended {
            return Err(failed("the compressed content does not end"));
        }
        Ok(self.out)
    }
}

/// The longest header a zstd frame has: its magic number, the descriptor, the
/// window, a dictionary id and the content size.
const FRAME_HEADER_MAX: usize = 4 + 1 + 1 + 4 + 8;

/// The window and optional content length declared by the zstd frame
/// (RFC 8878, 3.1.1.1), or `None` until the header is complete.
///
/// A frame that is not a zstd frame (a skippable one is not), that uses the
/// reserved bit or that names a dictionary is refused.
fn declared_header(head: &[u8]) -> io::Result<Option<(u64, Option<u64>)>> {
    for (index, expected) in ZSTD_MAGIC.iter().enumerate() {
        match head.get(index) {
            None => return Ok(None),
            Some(byte) if byte != expected => {
                return Err(failed("the content is not a zstd frame"));
            }
            Some(_) => {}
        }
    }
    let Some(&descriptor) = head.get(ZSTD_MAGIC.len()) else {
        return Ok(None);
    };
    if descriptor & 0x08 != 0 {
        return Err(failed("the zstd frame header uses a reserved bit"));
    }
    if descriptor & 0x03 != 0 {
        return Err(failed("the zstd frame names a dictionary"));
    }
    let single_segment = descriptor & 0x20 != 0;
    let size_len = match descriptor >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let at = ZSTD_MAGIC.len() + 1 + usize::from(!single_segment);
    let Some(size) = head.get(at..at + size_len) else {
        return Ok(None);
    };
    let size = if size_len == 0 {
        None
    } else {
        let mut content = size
            .iter()
            .rev()
            .fold(0_u64, |value, byte| value << 8 | u64::from(*byte));
        if size_len == 2 {
            content = content.saturating_add(256);
        }
        Some(content)
    };

    if let (true, Some(size)) = (single_segment, size) {
        // No window byte: the entire content is the window.
        return Ok(Some((size, Some(size))));
    }

    let Some(&window) = head.get(ZSTD_MAGIC.len() + 1) else {
        return Ok(None);
    };
    let base = 1_u64 << (10 + u32::from(window >> 3));
    Ok(Some((base + base / 8 * u64::from(window & 0x07), size)))
}

/// Where the opened frames go: to the writer as they are, or through the
/// decompression.
enum Decoded<W: Write> {
    Raw(W),
    Zstd(Box<Inflate<W>>),
}

impl<W: Write> Decoded<W> {
    fn new(out: W, codec: u8, window_log: u32, max_size: Option<usize>) -> io::Result<Self> {
        match codec {
            CODEC_RAW => Ok(Self::Raw(out)),
            CODEC_ZSTD => Ok(Self::Zstd(Box::new(Inflate::new(
                out, window_log, max_size,
            )?))),
            _ => Err(failed("unknown codec tag")),
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Raw(out) => out.write_all(bytes),
            Self::Zstd(inflate) => inflate.write_all(bytes),
        }
    }

    /// The writer, once everything that was compressed has come out: a
    /// compressed stream that does not end is an error.
    fn finish(self) -> io::Result<W> {
        match self {
            Self::Raw(out) => Ok(out),
            Self::Zstd(inflate) => inflate.finish(),
        }
    }
}

/// Opens STREAM frames as they come, regardless of the header around them.
pub(crate) struct Unframer<W: Write> {
    out: Decoded<W>,
    cipher: ChaCha20Poly1305,
    aad: Vec<u8>,
    counter: u64,
    /// The sealed frame that is being collected. A full one is opened only
    /// when more comes, because the last frame opens as such only.
    pending: Vec<u8>,
}

impl<W: Write> Unframer<W> {
    pub(super) fn new(
        out: W,
        key: &[u8; 32],
        aad: Vec<u8>,
        codec: u8,
        window_log: u32,
        max_size: Option<usize>,
    ) -> io::Result<Self> {
        Ok(Self {
            out: Decoded::new(out, codec, window_log, max_size)?,
            cipher: cipher_for(key).map_err(io::Error::other)?,
            aad,
            counter: 0,
            pending: Vec::with_capacity(SEALED_FRAME_LEN),
        })
    }

    pub(crate) fn push(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.pending.len() == SEALED_FRAME_LEN {
                self.open(false)?;
            }
            let room = SEALED_FRAME_LEN.saturating_sub(self.pending.len());
            let (now, later) = bytes
                .split_at_checked(bytes.len().min(room))
                .unwrap_or((bytes, &[]));
            self.pending.extend_from_slice(now);
            bytes = later;
        }

        Ok(())
    }

    fn open(&mut self, last: bool) -> io::Result<()> {
        if self.pending.len() < TAG_LEN {
            return Err(failed("the blob ends within a frame"));
        }
        // Empty only when it is all there is: an empty frame after others is
        // not how any content is sealed.
        if self.pending.len() == TAG_LEN && self.counter > 0 {
            return Err(failed("the blob ends with an empty frame"));
        }
        let nonce = frame_nonce(self.counter, last).map_err(io::Error::other)?;
        let frame = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: self.pending.as_slice(),
                    aad: &self.aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| failed("content decryption failed"))?;
        self.out.write_all(&frame)?;
        self.pending.clear();
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| failed("a blob has no more frames than a counter counts"))?;

        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<W> {
        // A full frame is kept until more comes, so there is always one left
        // to be the last.
        if self.pending.is_empty() {
            return Err(failed("the blob ends before its last frame"));
        }
        self.open(true)?;
        self.out.finish()
    }
}

/// What an [`Opener`] has of its blob.
enum Body<W: Write> {
    /// Not yet the header, which says how the rest is read.
    Header(W),
    /// Version 2.
    Framed(Unframer<W>),
}

/// Opens the blob that is written to it, a part at a time, and writes its
/// content to `out`: what a frame holds as soon as the frame is authentic.
///
/// The content is whole and authentic only once [`Opener::finish`] has
/// returned without an error. What was written to `out` before an error is
/// the beginning of the content at best, and is to be thrown away.
pub struct Opener<W: Write> {
    key: Zeroizing<[u8; 32]>,
    content_id: String,
    header: Vec<u8>,
    /// `None` once the blob failed to open.
    body: Option<Body<W>>,
}

impl<W: Write> Opener<W> {
    /// Open a blob of the content `content_id` under its key, into `out`.
    #[must_use]
    pub fn new(out: W, content_id: &str, content_key: &[u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(*content_key),
            content_id: content_id.to_string(),
            header: Vec::with_capacity(HEADER_LEN),
            body: Some(Body::Header(out)),
        }
    }

    /// What the header says of the rest.
    fn begin(&self, out: W) -> io::Result<Body<W>> {
        let mut header = self.header.iter().copied();
        let (Some(version), Some(codec)) = (header.next(), header.next()) else {
            return Err(failed("blob too short"));
        };
        match version {
            VERSION_FRAMED => Ok(Body::Framed(Unframer::new(
                out,
                &self.key,
                content_aad(&self.content_id, VERSION_FRAMED, codec),
                codec,
                WINDOW_LOG_MAX,
                None,
            )?)),
            _ => Err(failed("unsupported blob version")),
        }
    }

    /// The end of the blob: its last frame has to open as the last, and the
    /// content has to end where the compression says it does. Gives back the
    /// writer, which has the whole content now.
    ///
    /// # Errors
    /// Returns an error if the blob is cut short, is not authentic, or its
    /// content cannot be written.
    pub fn finish(self) -> Result<W> {
        match self.body {
            None => Err(anyhow!("the blob did not open")),
            Some(Body::Header(_)) => Err(anyhow!("blob too short")),
            Some(Body::Framed(frames)) => Ok(frames.finish()?),
        }
    }
}

impl<W: Write> Write for Opener<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut rest = bytes;
        if self.header.len() < HEADER_LEN {
            let missing = HEADER_LEN.saturating_sub(self.header.len());
            let (header, body) = rest
                .split_at_checked(rest.len().min(missing))
                .unwrap_or((rest, &[]));
            self.header.extend_from_slice(header);
            rest = body;
            if self.header.len() == HEADER_LEN
                && let Some(Body::Header(out)) = self.body.take()
            {
                self.body = Some(self.begin(out)?);
            }
        }

        // Nothing more is opened of a blob that failed: the error stays.
        match self.body.take() {
            None => return Err(failed("the blob did not open")),
            Some(Body::Header(out)) => self.body = Some(Body::Header(out)),
            Some(Body::Framed(mut frames)) => {
                frames.push(rest)?;
                self.body = Some(Body::Framed(frames));
            }
        }

        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::crypto::{content_keypair, decrypt};
    use bip39::{Language, Mnemonic, WordCount};
    use rand::Rng;

    const TEST_ID: &str = "a3f1c2d4e5b60718";

    /// A key to seal with in a test, and the mnemonic that unwraps what is
    /// wrapped to it.
    fn keys() -> Result<(Mnemonic, PublicKey)> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;
        Ok((mnemonic, public_key))
    }

    fn seal(content: &[u8], key: [u8; 32], id: &str) -> Result<Vec<u8>> {
        let (_, public_key) = keys()?;
        let mut sealer = Sealer::with_key(Vec::new(), Zeroizing::new(key), id)?;
        sealer.write_all(content)?;
        Ok(sealer.finish(&[public_key])?.0)
    }

    /// Open a blob that comes in pieces of `piece` bytes.
    fn open(blob: &[u8], key: [u8; 32], id: &str, piece: usize) -> Result<Vec<u8>> {
        let mut opener = Opener::new(Vec::new(), id, &key);
        for part in blob.chunks(piece.max(1)) {
            opener.write_all(part)?;
        }
        opener.finish()
    }

    /// Random bytes: they do not compress, so the frames are as long as the
    /// content says.
    fn noise(len: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; len];
        rand::rng().fill_bytes(&mut bytes);
        bytes
    }

    /// The length of the compressed bytes in a blob: without the header and
    /// the tags.
    fn payload_len(blob: &[u8]) -> usize {
        let sealed = blob.len() - HEADER_LEN;
        sealed - sealed.div_ceil(SEALED_FRAME_LEN).max(1) * TAG_LEN
    }

    /// Content of every size around the length of a frame comes back, however
    /// the blob is cut when it is read, and the key that was wrapped opens it.
    #[test]
    fn what_is_sealed_opens_again() -> Result<()> {
        let (mnemonic, public_key) = keys()?;
        for len in [
            0,
            1,
            FRAME_LEN - 1,
            FRAME_LEN,
            FRAME_LEN + 1,
            3 * FRAME_LEN + 17,
        ] {
            for content in [noise(len), vec![b'a'; len]] {
                let mut sealer = Sealer::new(Vec::new(), TEST_ID)?;
                // Written in pieces that do not line up with the frames.
                for part in content.chunks(5000) {
                    sealer.write_all(part)?;
                }
                let (blob, keys) = sealer.finish(&[public_key])?;
                let [key] = keys.as_slice() else {
                    return Err(anyhow!("one wrap for one recipient"));
                };
                assert_eq!(blob.get(..HEADER_LEN), Some(&[2, CODEC_ZSTD][..]));

                let key = decrypt(
                    &key.wrapped,
                    &key.ephemeral_public_key,
                    &mnemonic,
                    &wrapped_key_context(TEST_ID),
                )?;
                let key: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("bad key length"))?;
                for piece in [1, 7, SEALED_FRAME_LEN, SEALED_FRAME_LEN + 1, blob.len()] {
                    assert_eq!(open(&blob, key, TEST_ID, piece)?, content, "{len} {piece}");
                }
            }
        }

        Ok(())
    }

    /// The frames are as the format says: full ones, then the last, which is
    /// shorter or full and is empty only for content that compresses to
    /// nothing more than a full frame. Each has its tag.
    #[test]
    fn a_blob_is_cut_into_frames() -> Result<()> {
        let key = [3; 32];
        // Nothing at all still has a last frame.
        let empty = seal(b"", key, TEST_ID)?;
        assert!(empty.len() > HEADER_LEN + TAG_LEN);
        assert!(empty.len() < HEADER_LEN + SEALED_FRAME_LEN);

        let blob = seal(&noise(5 * FRAME_LEN), key, TEST_ID)?;
        let sealed = blob.len() - HEADER_LEN;
        // What does not compress is a little longer than it was.
        assert!(payload_len(&blob) > 5 * FRAME_LEN);
        assert_eq!(sealed.div_ceil(SEALED_FRAME_LEN), 6);
        assert!(sealed % SEALED_FRAME_LEN > TAG_LEN);

        Ok(())
    }

    /// One content under one key is one blob: the nonces are the frame
    /// numbers, and nothing in the blob is drawn at random.
    #[test]
    fn a_key_and_a_content_give_one_blob() -> Result<()> {
        let content = b"hello world ".repeat(20_000);
        let blob = seal(&content, [5; 32], TEST_ID)?;
        assert_eq!(blob, seal(&content, [5; 32], TEST_ID)?);
        assert_ne!(blob, seal(&content, [6; 32], TEST_ID)?);

        Ok(())
    }

    /// A blob that was sealed once by this implementation, with the key 5…5
    /// for `TEST_ID`, still opens: the format is what it was. (It is checked
    /// by opening, not by sealing again: the bytes a compression writes may
    /// differ from one release of it to the next, what they mean does not.)
    #[test]
    fn a_known_blob_opens() -> Result<()> {
        const BLOB: &str = "0201efddee5657242d3bfe3d0e2f00bcd46845e240d9daf2c836c7347dad288c74cd";

        assert_eq!(
            open(&hex::decode(BLOB)?, [5; 32], TEST_ID, 4096)?,
            b"payload"
        );

        Ok(())
    }

    /// A blob opens only as the content it was sealed for, under its key.
    #[test]
    fn another_key_or_content_does_not_open() -> Result<()> {
        let key = [7; 32];
        let blob = seal(&noise(2 * FRAME_LEN), key, TEST_ID)?;

        assert!(open(&blob, key, TEST_ID, 4096).is_ok());
        assert!(open(&blob, [8; 32], TEST_ID, 4096).is_err());
        assert!(open(&blob, key, "0000000000000000", 4096).is_err());

        Ok(())
    }

    /// The frames of a blob open only as they were sealed: all of them, each
    /// once, in their order, with the last one last.
    #[test]
    fn frames_that_are_moved_or_missing_do_not_open() -> Result<()> {
        let key = [9; 32];
        let content = noise(3 * FRAME_LEN + 100);
        let blob = seal(&content, key, TEST_ID)?;
        let (header, sealed) = blob.split_at(HEADER_LEN);
        let frames: Vec<&[u8]> = sealed.chunks(SEALED_FRAME_LEN).collect();
        assert_eq!(frames.len(), 4);
        let join = |order: &[usize]| -> Vec<u8> {
            let mut blob = header.to_vec();
            for index in order {
                blob.extend_from_slice(frames.get(*index).copied().unwrap_or_default());
            }
            blob
        };
        assert_eq!(open(&join(&[0, 1, 2, 3]), key, TEST_ID, 4096)?, content);

        for (what, order) in [
            ("cut at a frame", &[0, 1, 2][..]),
            ("cut to nothing", &[]),
            ("without its first frame", &[1, 2, 3]),
            ("without a frame in the middle", &[0, 2, 3]),
            ("with two frames swapped", &[1, 0, 2, 3]),
            ("with a frame twice", &[0, 1, 1, 2, 3]),
            ("with the last frame twice", &[0, 1, 2, 3, 3]),
            ("with the last frame first", &[3, 0, 1, 2]),
        ] {
            assert!(open(&join(order), key, TEST_ID, 4096).is_err(), "{what}");
        }

        // Cut within a frame, or with something after the last.
        for cut in [1, TAG_LEN - 1, TAG_LEN, 100] {
            let short = blob.get(..blob.len() - cut).unwrap_or_default();
            assert!(open(short, key, TEST_ID, 4096).is_err(), "cut by {cut}");
        }
        let mut longer = blob.clone();
        longer.push(0);
        assert!(open(&longer, key, TEST_ID, 4096).is_err());

        Ok(())
    }

    /// A content that fills its frames exactly ends with a full frame, not
    /// with an empty one after it; and an empty frame that is put after the
    /// others is refused, also when it is authentic.
    #[test]
    fn an_empty_frame_ends_only_an_empty_blob() -> Result<()> {
        let key = [11; 32];
        let (_, public_key) = keys()?;
        let aad = content_aad(TEST_ID, VERSION_FRAMED, CODEC_RAW);
        let cipher = cipher_for(&key)?;
        let frame = |counter, last, payload: &[u8]| -> Result<Vec<u8>> {
            cipher
                .encrypt(
                    &frame_nonce(counter, last)?,
                    Payload {
                        msg: payload,
                        aad: &aad,
                    },
                )
                .map_err(|_| anyhow!("cannot seal a frame"))
        };
        let full = vec![1_u8; FRAME_LEN];
        let header = [VERSION_FRAMED, CODEC_RAW];

        // As the sealer writes it: one frame, full, and the last.
        let mut frames = Frames {
            out: Vec::new(),
            cipher: cipher_for(&key)?,
            aad: aad.clone(),
            counter: 0,
            pending: Zeroizing::new(Vec::new()),
        };
        frames.write_all(&full)?;
        let sealed = frames.finish()?;
        assert_eq!(sealed, frame(0, true, &full)?);
        let blob = [&header[..], &sealed].concat();
        assert_eq!(open(&blob, key, TEST_ID, 4096)?, full);

        // The same content with an empty last frame after it: every frame is
        // authentic, and it is not a blob.
        let blob = [&header[..], &frame(0, false, &full)?, &frame(1, true, b"")?].concat();
        assert!(open(&blob, key, TEST_ID, 4096).is_err());

        // Nothing but an empty last frame is the empty content.
        let blob = [&header[..], &frame(0, true, b"")?].concat();
        assert_eq!(open(&blob, key, TEST_ID, 4096)?, b"");
        // And a header alone is no blob.
        assert!(open(&header, key, TEST_ID, 4096).is_err());
        let _ = public_key;

        Ok(())
    }

    /// Nothing comes out of a blob after a frame of it failed to open, and
    /// what came out before is not called the content.
    #[test]
    fn a_blob_that_failed_stays_failed() -> Result<()> {
        let key = [13; 32];
        let mut blob = seal(&noise(3 * FRAME_LEN), key, TEST_ID)?;
        // One bit in the second frame.
        if let Some(byte) = blob.get_mut(HEADER_LEN + SEALED_FRAME_LEN + 10) {
            *byte ^= 1;
        }

        let mut opener = Opener::new(Vec::new(), TEST_ID, &key);
        let failed_at = blob
            .chunks(4096)
            .position(|part| opener.write_all(part).is_err())
            .ok_or_else(|| anyhow!("every part was taken"))?;
        // The first frame was open by then, and no more than it.
        assert!(failed_at * 4096 > SEALED_FRAME_LEN);
        assert!(opener.write_all(b"more").is_err());
        assert!(opener.finish().is_err());

        Ok(())
    }

    /// A version 2 blob of `payload` as it is, under `codec`: what the sealer
    /// writes around the compressed content.
    fn framed(codec: u8, payload: &[u8], key: [u8; 32]) -> Result<Vec<u8>> {
        let mut frames = Frames {
            out: vec![VERSION_FRAMED, codec],
            cipher: cipher_for(&key)?,
            aad: content_aad(TEST_ID, VERSION_FRAMED, codec),
            counter: 0,
            pending: Zeroizing::new(Vec::new()),
        };
        frames.write_all(payload)?;
        Ok(frames.finish()?)
    }

    /// The frames are what another implementation of ChaCha20-Poly1305 makes
    /// of the format: the SHA-256 of blobs that were built with one, for
    /// contents around the length of a frame, under the key 5…5 for `TEST_ID`
    /// and without compression. The content is the bytes 0, 1, … 250, again
    /// and again.
    #[test]
    fn blobs_are_what_the_format_says() -> Result<()> {
        use sha2::{Digest, Sha256};

        for (len, digest) in [
            (
                0,
                "d99d4774ef62d751fb065224d92e5f6fa085d48afdd020a0523c321a9775440f",
            ),
            (
                1,
                "fbb91553654722f0b4d0326be121dc8c4551fe22d80d8fe2340a13891bdc5db8",
            ),
            (
                FRAME_LEN - 1,
                "f70365c48c09538c4fbb18f796aaf1ba6ce9e83fbc800c06a90d15b97e76ec9b",
            ),
            (
                FRAME_LEN,
                "4ce91651ddc4d2e805cead623a11229f05d70a5ce62c69d2d98c2fabefd2a87d",
            ),
            (
                FRAME_LEN + 1,
                "049078fa2d4b4f481b65c6e32f5eee353233d0de2502b4555773745bdad41ce0",
            ),
            (
                2 * FRAME_LEN,
                "9002bc31ce558a8ecff98cb5317522636a914711cc243d0ba78e2b27d580eb95",
            ),
        ] {
            let content: Vec<u8> = (0..=250_u8).cycle().take(len).collect();
            let blob = framed(CODEC_RAW, &content, [5; 32])?;
            assert_eq!(hex::encode(Sha256::digest(&blob)), digest, "{len}");
            assert_eq!(open(&blob, [5; 32], TEST_ID, 4096)?, content, "{len}");
        }

        Ok(())
    }

    /// The compressed content is one zstd frame: what is not one, what does
    /// not end, and what goes on after it are refused, also in frames that
    /// are authentic.
    #[test]
    fn compressed_content_is_one_whole_frame() -> Result<()> {
        let key = [17; 32];
        let content = b"hello world ".repeat(1000);
        let compressed = zstd::encode_all(content.as_slice(), ZSTD_LEVEL)?;
        let open_framed = |payload: &[u8]| -> Result<Vec<u8>> {
            open(&framed(CODEC_ZSTD, payload, key)?, key, TEST_ID, 4096)
        };
        assert_eq!(open_framed(&compressed)?, content);

        // Twice the frame, which a decoder would read as the content twice.
        assert!(open_framed(&[compressed.clone(), compressed.clone()].concat()).is_err());
        // A byte after it.
        assert!(open_framed(&[compressed.as_slice(), &[0]].concat()).is_err());
        // Without its end.
        let short = compressed.get(..compressed.len() - 1).unwrap_or_default();
        assert!(open_framed(short).is_err());
        // A frame that a decoder skips, alone and before the content.
        let skipped = [&[0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 0][..]].concat();
        assert!(open_framed(&skipped).is_err());
        assert!(open_framed(&[skipped, compressed].concat()).is_err());
        // Nothing, and what is no zstd at all.
        assert!(open_framed(b"").is_err());
        assert!(open_framed(b"payload").is_err());

        Ok(())
    }

    /// A blob that asks for more memory to be opened than the format allows
    /// is refused, however little is in it.
    #[test]
    fn a_window_past_the_limit_is_refused() -> Result<()> {
        let key = [19; 32];
        let content = noise(1000);
        for (window_log, opens) in [(WINDOW_LOG_MAX, true), (WINDOW_LOG_MAX + 1, false)] {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), ZSTD_LEVEL)?;
            encoder.set_parameter(CParameter::WindowLog(window_log))?;
            encoder.write_all(&content)?;
            let blob = framed(CODEC_ZSTD, &encoder.finish()?, key)?;
            assert_eq!(
                open(&blob, key, TEST_ID, 4096).ok(),
                opens.then(|| content.clone()),
                "{window_log}"
            );
        }

        Ok(())
    }

    /// The header of a zstd frame says its window: the content size of a
    /// single segment, or the window byte.
    #[test]
    fn the_header_of_a_frame_says_its_window() -> Result<()> {
        let magic = ZSTD_MAGIC.as_slice();
        let single = [magic, &[0xe0], &(9_u64 << 20).to_le_bytes()].concat();
        assert_eq!(declared_header(&single)?, Some((9 << 20, Some(9 << 20))));
        for len in 0..single.len() {
            let head = single.get(..len).unwrap_or_default();
            assert_eq!(declared_header(head)?, None, "{len}");
        }
        // A size of two bytes counts from 256.
        assert_eq!(
            declared_header(&[magic, &[0x60, 0, 0]].concat())?,
            Some((256, Some(256)))
        );
        // 2^(10 + 11), and three eighths of that again.
        assert_eq!(
            declared_header(&[magic, &[0x00, 0x5b]].concat())?,
            Some(((1 << 21) + 3 * (1 << 18), None))
        );
        // A dictionary, the reserved bit, a skippable frame.
        for head in [
            [magic, &[0x01]].concat(),
            [magic, &[0x08]].concat(),
            vec![0x50, 0x2a, 0x4d, 0x18],
        ] {
            assert!(declared_header(&head).is_err(), "{head:x?}");
        }

        Ok(())
    }

    /// The window a frame asks for is looked at before the frame is read:
    /// also in a frame whose content is short and has its size given, which
    /// the decoder reads in one go.
    #[test]
    fn a_window_is_looked_at_before_the_frame_is_read() -> Result<()> {
        let key = [29; 32];
        let content = noise(5000);
        let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
        compressor.set_parameter(CParameter::WindowLog(10))?;
        let payload = compressor.compress(&content)?;
        // The size is given, and the window has a byte of its own.
        let descriptor = payload.get(4).copied().unwrap_or_default();
        assert_eq!((descriptor & 0x20, descriptor >> 6), (0, 1));
        let blob = framed(CODEC_ZSTD, &payload, key)?;
        assert_eq!(open(&blob, key, TEST_ID, 4096)?, content);

        for (exponent, opens) in [
            (WINDOW_LOG_MAX - 10, true),
            (WINDOW_LOG_MAX - 9, false),
            (31, false),
        ] {
            let mut asking = payload.clone();
            if let Some(window) = asking.get_mut(5) {
                *window = u8::try_from(exponent << 3)?;
            }
            let blob = framed(CODEC_ZSTD, &asking, key)?;
            assert_eq!(
                open(&blob, key, TEST_ID, 4096).ok(),
                opens.then(|| content.clone()),
                "{exponent}"
            );
        }

        Ok(())
    }

    /// A blob of version 1, sealed in one piece for `TEST_ID`.
    fn whole(codec: u8, payload: &[u8], key: [u8; 32]) -> Result<Vec<u8>> {
        let nonce = [7_u8; 12];
        let sealed = cipher_for(&key)?
            .encrypt(
                &nonce_from(&nonce)?,
                Payload {
                    msg: payload,
                    aad: &content_aad(TEST_ID, 1, codec),
                },
            )
            .map_err(|_| anyhow!("cannot seal"))?;
        Ok([&[1, codec][..], &nonce, &sealed].concat())
    }

    /// A blob of version 1 is refused at its header: it could only be opened
    /// whole in memory. That holds for one that an earlier release made (the
    /// key and content `ID`), and for any other.
    #[test]
    fn a_blob_in_one_piece_is_not_read() -> Result<()> {
        const ID: &str = "abcd1234deadbeefabcd1234deadbeefabcd1234deadbeefabcd1234deadbeef";
        const BLOB: &str =
            "0100e1e6f47e01d4897da7d115adc134810390448fff821179bfd8c3bbcca4b70975f5042a";
        const KEY: &str = "633814cbccc9c3fef6c9de5f117c9f4d437e18abe2b7e0f9ab4894c19f6f5b0a";
        let key: [u8; 32] = hex::decode(KEY)?
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let compressed = zstd::encode_all(b"payload".as_slice(), ZSTD_LEVEL)?;
        for (blob, key, id) in [
            (hex::decode(BLOB)?, key, ID),
            (whole(CODEC_RAW, b"payload", [37; 32])?, [37; 32], TEST_ID),
            (whole(CODEC_ZSTD, &compressed, [37; 32])?, [37; 32], TEST_ID),
        ] {
            let (header, _) = blob.split_at(HEADER_LEN);
            let mut opener = Opener::new(Vec::new(), id, &key);
            let refused = opener.write_all(header).err();
            assert!(
                refused.is_some_and(|err| err.to_string().contains("unsupported blob version")),
                "{blob:x?}"
            );
        }

        Ok(())
    }

    /// A header that names another version or codec is refused.
    #[test]
    fn what_the_header_does_not_name_is_refused() -> Result<()> {
        let key = [15; 32];
        let blob = seal(b"payload", key, TEST_ID)?;
        for (index, value) in [(0, 0), (0, 1), (0, 3), (1, 0), (1, 2)] {
            let mut other = blob.clone();
            if let Some(byte) = other.get_mut(index) {
                *byte = value;
            }
            assert!(open(&other, key, TEST_ID, 4096).is_err(), "{index} {value}");
        }
        assert!(open(&[], key, TEST_ID, 4096).is_err());
        assert!(open(&[2], key, TEST_ID, 4096).is_err());

        Ok(())
    }
}
