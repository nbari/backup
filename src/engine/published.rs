//! The authenticated destination marker.

use crate::utils::tag::{CatalogKey, Tag};
use anyhow::{Result, anyhow};

/// How long a marker is.
pub const MARKER_LEN: usize = 57;

const MARKER_MAGIC: &[u8; 8] = b"backupd\0";
const FORMAT: u8 = 2;
const TAG_LEN: usize = 32;
pub(super) const RELEASE_05_DESTINATION: &str = "This destination holds a backup made with 0.5.x. \
    Recover or restore it with 0.5.x. The destination was left as it is. \
    Use another prefix or directory for a new backup.";

/// The marker of the destination `destination`.
#[must_use]
pub fn marker(key: &CatalogKey, destination: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MARKER_LEN);
    bytes.extend_from_slice(MARKER_MAGIC);
    bytes.push(FORMAT);
    bytes.extend_from_slice(destination);
    bytes.extend_from_slice(key.marker_tag(destination).as_bytes());
    bytes
}

/// The destination that the marker `bytes` names, once its tag holds.
///
/// # Errors
/// Returns an error if `bytes` is not a marker of this format, or its tag was
/// not made with `key`.
pub fn read_marker(key: &CatalogKey, bytes: &[u8]) -> Result<[u8; 16]> {
    let mut reader = marker_fields(bytes)?;
    let destination = reader.array::<16>()?;
    let tag = Tag::from_bytes(reader.array::<TAG_LEN>()?);
    key.verify_marker(&destination, &tag)
        .map_err(|_| anyhow!("the marker of the destination is not this backup's"))?;
    Ok(destination)
}

/// Unauthenticated identity for advisory disk sampling only.
pub(crate) fn marker_identity(bytes: &[u8]) -> Result<[u8; 16]> {
    let mut reader = marker_fields(bytes)?;
    reader.array()
}

// Format 1 is identified only to refuse it before enrollment or recovery.
pub(crate) fn check_marker_format(bytes: &[u8]) -> Result<()> {
    marker_fields(bytes).map(|_| ())
}

fn marker_fields(bytes: &[u8]) -> Result<Fields<'_>> {
    let mut reader = Fields::of(bytes, MARKER_LEN, "marker")?;
    if reader.array::<8>()? != *MARKER_MAGIC {
        return Err(anyhow!("not a marker"));
    }
    let [format] = reader.array::<1>()?;
    match format {
        FORMAT => Ok(reader),
        1 => Err(anyhow!(RELEASE_05_DESTINATION)),
        _ => Err(anyhow!("a marker of format {format}, not {FORMAT}")),
    }
}

/// Reads the fixed fields of an object of exactly `len` bytes, in order.
struct Fields<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Fields<'a> {
    fn of(bytes: &'a [u8], len: usize, what: &'static str) -> Result<Self> {
        if bytes.len() != len {
            return Err(anyhow!("a {what} of {} bytes, not {len}", bytes.len()));
        }
        Ok(Self { rest: bytes, what })
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (field, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| anyhow!("the {} is cut short", self.what))?;
        self.rest = rest;
        Ok(*field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    const MARKER_C: &str = "6261636b75706400020505050505050505050505050505050563d05f63a15724f5438e87b76aafa8708c7b0d5f00a24a498d0dbd24294760d9";

    fn key(byte: u8) -> CatalogKey {
        CatalogKey::from(Zeroizing::new([byte; 32]))
    }

    #[test]
    fn the_marker_has_its_documented_bytes() {
        let encoded = marker(&key(9), &[5; 16]);
        assert_eq!(encoded.len(), MARKER_LEN);
        assert_eq!(hex::encode(&encoded), MARKER_C);
    }

    /// A marker is read back under its own key only, and as it was written.
    #[test]
    fn a_marker_is_read_only_as_it_was_written() -> Result<()> {
        let bytes = marker(&key(1), &[5; 16]);
        assert_eq!(read_marker(&key(1), &bytes)?, [5; 16]);
        assert!(read_marker(&key(2), &bytes).is_err());
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            assert!(read_marker(&key(1), &changed).is_err(), "byte {index}");
        }
        for len in [0, MARKER_LEN - 1, MARKER_LEN + 1] {
            let mut resized = bytes.clone();
            resized.resize(len, 0);
            assert!(read_marker(&key(1), &resized).is_err(), "{len}");
        }
        Ok(())
    }
}
