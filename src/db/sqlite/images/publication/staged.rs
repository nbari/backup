use std::io::{self, Read, Write};

use crate::{
    format1::page_map::PieceRecord,
    storage::spool::{Scratch, Spool, Spooled},
    utils::hash::BlobDigest,
};

#[derive(Clone, Copy)]
struct Object {
    digest: BlobDigest,
    offset: u64,
}

pub(super) struct Staging {
    spool: Spool,
    objects: Vec<Object>,
    end: u64,
}

impl Staging {
    pub(super) fn new(scratch: &Scratch) -> Self {
        Self {
            spool: scratch.bounded_spool(0),
            objects: Vec::new(),
            end: 0,
        }
    }

    pub(super) fn push(&mut self, piece: &PieceRecord, stored: &[u8]) -> io::Result<()> {
        self.spool.write_all(stored)?;
        self.objects.push(Object {
            digest: BlobDigest {
                hash: *piece.hash().as_bytes(),
                len: piece.length(),
            },
            offset: self.end,
        });
        self.end += piece.length();
        Ok(())
    }

    pub(super) fn finish(mut self) -> StagedPieces {
        self.objects
            .sort_unstable_by_key(|object| object.digest.hash);
        StagedPieces {
            spool: self.spool.finish(),
            objects: self.objects,
        }
    }
}

pub(super) struct StagedPieces {
    spool: Spooled,
    objects: Vec<Object>,
}

impl StagedPieces {
    #[cfg(test)]
    pub(super) fn spilled(&self) -> bool {
        self.spool.in_memory().is_none()
    }

    pub(super) fn objects(&self) -> impl Iterator<Item = StagedPiece<'_>> {
        self.objects.iter().map(|object| StagedPiece {
            spool: &self.spool,
            object: *object,
        })
    }

    pub(super) fn find(&self, hash: &[u8; 32]) -> Option<StagedPiece<'_>> {
        self.objects
            .binary_search_by_key(hash, |object| object.digest.hash)
            .ok()
            .and_then(|index| self.objects.get(index))
            .map(|object| StagedPiece {
                spool: &self.spool,
                object: *object,
            })
    }
}

/// One immutable object in the spool shared by the new pieces.
pub struct StagedPiece<'a> {
    spool: &'a Spooled,
    object: Object,
}

impl StagedPiece<'_> {
    /// The hash and exact extent of the piece.
    #[must_use]
    pub fn digest(&self) -> BlobDigest {
        self.object.digest
    }

    /// Read the same stored bytes from the beginning on every call.
    ///
    /// # Errors
    /// Returns an error if the object cannot be read or the output fails.
    pub fn encode(&self, mut output: impl Write) -> io::Result<()> {
        let mut input = PieceReader {
            spool: self.spool,
            offset: self.object.offset,
        }
        .take(self.object.digest.len);
        if io::copy(&mut input, &mut output)? != self.object.digest.len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Incomplete staged piece",
            ));
        }
        Ok(())
    }
}

struct PieceReader<'a> {
    spool: &'a Spooled,
    offset: u64,
}

impl Read for PieceReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.spool.read_at(buffer, self.offset)?;
        self.offset += read as u64;
        Ok(read)
    }
}
