//! The immutable objects of a paged catalog publication.
//!
//! The piece and manifest envelopes start with their magic, format 1 and
//! identity, then carry the ephemeral public key, the wrapped key, and one
//! zstd v2 blob. Piece plaintext is a sequence of whole pages in slot order.
//! The tagged head authenticates the manifest, which authenticates the pieces.

pub(crate) mod head;
pub(crate) mod manifest;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod plan;
pub(crate) mod recovery;
pub(crate) mod state;
mod work;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use crate::{
    storage::{
        Generation, Namespace,
        spool::{Scratch, Spool, Spooled},
    },
    utils::{
        crypto::unwrap_key,
        hash::BlobDigest,
        sealing::{Opener, Sealer, wrapped_key_context},
    },
};
use anyhow::{Context as _, Result, ensure};
use std::io::{self, BufReader, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PIECE_MAGIC: [u8; 8] = *b"backupP\0";
const MANIFEST_MAGIC: [u8; 8] = *b"backupM\0";
const FORMAT: u8 = 1;
const WRAPPED_LEN: usize = 61;
const ZSTD_V2: [u8; 2] = [2, 1];
const TAG_LEN: u64 = 16;

pub(crate) const PAGE_SIZE: u32 = 4096;
pub(crate) const PIECE_PAGES: u16 = 1024;
const PIECE_MAX: u64 = 5 << 20;
const IMAGE_MAX: u64 = 1 << 40;
const MANIFEST_MAX: u64 = 1 << 40;
const PIECE_MIN: u64 = 8 + 1 + 16 + 32 + WRAPPED_LEN as u64 + 2 + TAG_LEN;
const MANIFEST_MIN: u64 = PIECE_MIN + 8;

/// The digest names the complete sealed object and the count names the
/// number of whole pages the authenticated plaintext must contain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Piece {
    pub(crate) sealed: BlobDigest,
    pub(crate) pages: u16,
}

impl Piece {
    fn check(self) -> Result<()> {
        ensure!(
            (1..=PIECE_PAGES).contains(&self.pages),
            "invalid piece page count"
        );
        ensure!(
            (PIECE_MIN..=PIECE_MAX).contains(&self.sealed.len),
            "invalid sealed piece length"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ManifestAt<'a> {
    pub(crate) namespace: &'a Namespace,
    pub(crate) destination: [u8; 16],
    pub(crate) generation: Generation,
}

#[derive(Clone, Copy)]
enum Envelope<'a> {
    Piece(&'a Namespace, [u8; 16]),
    Manifest(ManifestAt<'a>),
}

impl Envelope<'_> {
    fn content_id(self) -> String {
        match self {
            Self::Piece(namespace, id) => {
                format!("catalog piece v1 {namespace} {}", hex::encode(id))
            }
            Self::Manifest(at) => format!(
                "catalog manifest v1 {} {} {}",
                at.namespace,
                hex::encode(at.destination),
                at.generation,
            ),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn prefix(self) -> Vec<u8> {
        let mut prefix = Vec::new();
        match self {
            Self::Piece(_, id) => {
                prefix.extend_from_slice(&PIECE_MAGIC);
                prefix.push(FORMAT);
                prefix.extend_from_slice(&id);
            }
            Self::Manifest(at) => {
                prefix.extend_from_slice(&MANIFEST_MAGIC);
                prefix.push(FORMAT);
                prefix.extend_from_slice(&at.destination);
                prefix.extend_from_slice(&at.generation.get().to_be_bytes());
            }
        }
        prefix
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn seal_piece(
    pages: &[u8],
    recipient: &PublicKey,
    namespace: &Namespace,
    scratch: &Scratch,
) -> Result<(Piece, Spooled)> {
    ensure!(
        !pages.is_empty() && pages.len().is_multiple_of(PAGE_SIZE as usize),
        "expected whole pages"
    );
    let count = u16::try_from(pages.len() / PAGE_SIZE as usize)?;
    ensure!(count <= PIECE_PAGES, "too many pages in a piece");
    let envelope = Envelope::Piece(namespace, rand::random());
    let sealed = seal(envelope, recipient, scratch, |sealer| {
        Ok(sealer.write_all(pages)?)
    })?;
    let piece = Piece {
        sealed: sealed.digest(),
        pages: count,
    };
    piece.check()?;
    Ok((piece, sealed))
}

pub(crate) fn open_piece(
    sealed: &Spooled,
    piece: Piece,
    recipient: &StaticSecret,
    namespace: &Namespace,
    scratch: &Scratch,
) -> Result<Spooled> {
    piece.check()?;
    check_digest(sealed, piece.sealed)?;
    let mut reader = reader(sealed, 0);
    read_format(&mut reader, PIECE_MAGIC)?;
    let id = array(&mut reader)?;
    let len = u64::from(piece.pages) * u64::from(PAGE_SIZE);
    let plain = open_body(
        Envelope::Piece(namespace, id),
        &mut reader,
        recipient,
        Limited {
            spool: scratch.spool(),
            left: len,
        },
    )?;
    let plain = plain.spool.finish();
    ensure!(
        plain.digest().len == len,
        "incorrect piece plaintext length"
    );
    Ok(plain)
}

#[cfg_attr(not(test), allow(dead_code))]
fn seal(
    envelope: Envelope<'_>,
    recipient: &PublicKey,
    scratch: &Scratch,
    write: impl FnOnce(&mut Sealer<Spool>) -> Result<()>,
) -> Result<Spooled> {
    let content_id = envelope.content_id();
    let mut sealer = Sealer::new(scratch.spool(), recipient, &content_id)?;
    write(&mut sealer)?;
    let (body, key) = sealer.finish()?;
    ensure!(
        key.wrapped.len() == WRAPPED_LEN,
        "incorrect wrapped key length"
    );
    let mut out = scratch.spool();
    out.write_all(&envelope.prefix())?;
    out.write_all(&key.ephemeral_public_key)?;
    out.write_all(&key.wrapped)?;
    body.finish().write_to(&mut out)?;
    Ok(out.finish())
}

fn open_body<W: Write>(
    envelope: Envelope<'_>,
    reader: &mut impl Read,
    recipient: &StaticSecret,
    out: W,
) -> Result<W> {
    let ephemeral = array(reader)?;
    let wrapped = array::<WRAPPED_LEN>(reader)?;
    let header = array(reader)?;
    ensure!(header == ZSTD_V2, "expected a zstd v2 envelope");
    let content_id = envelope.content_id();
    let key = unwrap_key(
        &wrapped,
        &ephemeral,
        recipient,
        &wrapped_key_context(&content_id),
    )
    .context("cannot unwrap the catalog object key")?;
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(key.as_slice().try_into()?);

    // Plaintext stays in private scratch until the last frame opens.
    let mut opener = Opener::new(out, &content_id, &key);
    opener.write_all(&header)?;
    io::copy(reader, &mut opener)?;
    opener.finish()
}

fn check_digest(sealed: &Spooled, expected: BlobDigest) -> Result<()> {
    ensure!(
        sealed.digest() == expected,
        "sealed catalog object length or digest differs"
    );
    Ok(())
}

fn read_format(reader: &mut impl Read, magic: [u8; 8]) -> Result<()> {
    ensure!(
        array::<8>(reader)? == magic && array::<1>(reader)? == [FORMAT],
        "unexpected catalog object format"
    );
    Ok(())
}

fn array<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

struct Limited {
    spool: Spool,
    left: u64,
}

impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len() as u64;
        if len > self.left {
            return Err(io::Error::other(
                "catalog object exceeds its plaintext bound",
            ));
        }
        self.spool.write_all(bytes)?;
        self.left -= len;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.spool.flush()
    }
}

struct Reader<'a> {
    blob: &'a Spooled,
    offset: u64,
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.blob.read_at(buf, self.offset)?;
        self.offset += n as u64;
        Ok(n)
    }
}

fn reader(blob: &Spooled, offset: u64) -> BufReader<Reader<'_>> {
    BufReader::new(Reader { blob, offset })
}
