//! A digest-ordered list that can be read forward or from the end.

use super::{Piece, dictionary::Dictionary};
use crate::storage::spool::{Scratch, Spooled};
use anyhow::Result;
use std::io::{BufWriter, IntoInnerError};

pub(in crate::engine) struct PieceList {
    bytes: Spooled,
    count: u32,
}

impl PieceList {
    pub(in crate::engine) fn write(
        pieces: impl Iterator<Item = Result<Piece>>,
        scratch: &Scratch,
    ) -> Result<Self> {
        let mut out = BufWriter::new(scratch.bounded_spool(8 * 1024));
        let mut count = 0;
        for piece in pieces {
            piece?.write(&mut out)?;
            count += 1;
        }
        let bytes = out
            .into_inner()
            .map_err(IntoInnerError::into_error)?
            .finish();
        Ok(Self { bytes, count })
    }

    /// Keep only the pieces whose complete object key is absent from the
    /// baseline. Both dictionaries are ordered by digest.
    pub(in crate::engine) fn difference(
        pieces: impl ExactSizeIterator<Item = Result<Piece>>,
        mut baseline: impl Iterator<Item = Result<Piece>>,
        scratch: &Scratch,
    ) -> Result<Self> {
        let mut inherited = baseline.next().transpose()?;
        let selected = pieces.filter_map(|piece| {
            let result = (|| {
                let piece = piece?;
                while inherited.is_some_and(|old| old.sealed.hash < piece.sealed.hash) {
                    inherited = baseline.next().transpose()?;
                }
                Ok((inherited.is_none_or(|old| old.sealed != piece.sealed)).then_some(piece))
            })();
            result.transpose()
        });
        Self::write(selected, scratch)
    }

    /// Select pieces of a closure that came from its credited baseline.
    pub(in crate::engine) fn intersection(
        pieces: impl ExactSizeIterator<Item = Result<Piece>>,
        mut baseline: impl Iterator<Item = Result<Piece>>,
        scratch: &Scratch,
    ) -> Result<Self> {
        let mut inherited = baseline.next().transpose()?;
        let selected = pieces.filter_map(|piece| {
            let result = (|| {
                let piece = piece?;
                while inherited.is_some_and(|old| old.sealed.hash < piece.sealed.hash) {
                    inherited = baseline.next().transpose()?;
                }
                Ok(inherited
                    .is_some_and(|old| old.sealed == piece.sealed)
                    .then_some(piece))
            })();
            result.transpose()
        });
        Self::write(selected, scratch)
    }

    pub(super) fn dictionary(&self) -> Dictionary<'_> {
        Dictionary {
            bytes: &self.bytes,
            offset: 0,
            count: self.count,
        }
    }

    pub(in crate::engine) fn len(&self) -> u32 {
        self.count
    }

    pub(in crate::engine) fn pieces(&self) -> impl ExactSizeIterator<Item = Result<Piece>> + '_ {
        self.dictionary().pieces()
    }

    pub(in crate::engine) fn get(&self, index: u32) -> Result<Piece> {
        self.dictionary().get(index)
    }
}
