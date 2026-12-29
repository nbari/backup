//! The authenticated destination marker.

use crate::utils::tag::{CatalogKey, Tag};
use anyhow::{Result, anyhow};

/// How long a marker is.
pub const MARKER_LEN: usize = 57;

const MARKER_MAGIC: &[u8; 8] = b"backupd\0";
const FORMAT: u8 = 1;
const TAG_LEN: usize = 32;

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
    let mut reader = Fields::of(bytes, MARKER_LEN, "marker")?;
    reader.magic(*MARKER_MAGIC)?;
    let destination = reader.array::<16>()?;
    let tag = Tag::from_bytes(reader.array::<TAG_LEN>()?);
    key.verify_marker(&destination, &tag)
        .map_err(|_| anyhow!("the marker of the destination is not this backup's"))?;
    Ok(destination)
}

/// Unauthenticated identity for advisory disk sampling only.
pub(crate) fn marker_identity(bytes: &[u8]) -> Result<[u8; 16]> {
    let mut reader = Fields::of(bytes, MARKER_LEN, "marker")?;
    reader.magic(*MARKER_MAGIC)?;
    reader.array()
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

    /// The magic of the object, and its format.
    fn magic(&mut self, magic: [u8; 8]) -> Result<()> {
        if self.array::<8>()? != magic {
            return Err(anyhow!("not a {}", self.what));
        }
        let [format] = self.array::<1>()?;
        if format != FORMAT {
            return Err(anyhow!("a {} of format {format}, not {FORMAT}", self.what));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    const MARKER_C: &str = "6261636b757064000105050505050505050505050505050505faf0c9e31e58c75be396d78aa4fb80d991c229a619c1bd6b29a2133990eb7482";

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

    const FROZEN_CATALOG: &str = concat!(
        "6261636b75706300010000000000000005f449d593e42241e6b89bd9c24598cb",
        "bc34ecfa5df2a0daa49039d6c5e5d1fc7402656a93111f2ce50c88ba71241040",
        "0ef387542038f6aff4ac9ba302b4b5a3e06bdc99ef4c78335a665191d7b56fdf",
        "cad85e2a14fe0c31fa4ebd5858b602011cf58f9bbd4501b465dc8949dbff28ff",
        "dbdf25da9bfb8dedafc0088b885273a753b4fd374d1adb481082a6047f10ba4d",
        "01dfdefaa6d74f6eaa5aa6ff4ec97f25ee5e4495072cd88b0c81e0914a46e533",
        "4c2b283885f0",
    );

    // Keep checking the original v2 wrap and envelope context.
    #[test]
    fn the_frozen_catalog_envelope_keeps_opening() -> Result<()> {
        use crate::utils::{
            crypto::unwrap_key,
            sealing::{Opener, wrapped_key_context},
            tag::field,
        };
        use std::io::Write as _;
        use x25519_dalek::StaticSecret;

        let bytes = hex::decode(FROZEN_CATALOG)?;
        let (tagged, tag) = bytes.split_at(bytes.len() - TAG_LEN);
        let mut hasher = key(1).hasher(b"backup catalog v1");
        field(&mut hasher, tagged);
        Tag::from_bytes(*hasher.finalize().as_bytes()).verify(&Tag::from_bytes(tag.try_into()?))?;
        let (prefix, body) = tagged.split_at(110);
        let mut fields = Fields::of(prefix, 110, "sealed catalog")?;
        fields.magic(*b"backupc\0")?;
        assert_eq!(fields.array::<8>()?, 5_u64.to_be_bytes());
        let ephemeral = fields.array::<32>()?;
        let wrapped = fields.array::<61>()?;
        let secret = StaticSecret::from([3; 32]);
        let context = "catalog 5";
        let content_key = unwrap_key(&wrapped, &ephemeral, &secret, &wrapped_key_context(context))?;
        let content_key = Zeroizing::new(content_key.as_slice().try_into()?);
        let mut opener = Opener::new(Vec::new(), context, &content_key);
        opener.write_all(body)?;
        assert_eq!(opener.finish()?, b"a frozen catalog, sealed once");
        assert!(
            unwrap_key(
                &wrapped,
                &ephemeral,
                &secret,
                &wrapped_key_context("catalog 4")
            )
            .is_err()
        );
        Ok(())
    }
}
