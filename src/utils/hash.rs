use anyhow::Result;
use std::{io::Read, path::Path};

/// Get the plain BLAKE3 hash of a file.
///
/// Use this for non-identity integrity checks. Content identifiers stored in the
/// catalog use [`blake3_keyed`] so they reveal nothing without the naming key.
///
/// # Errors
/// Returns an error if the file cannot be opened or read.
pub fn blake3(file_path: &Path) -> Result<String> {
    hash_file(file_path, &mut blake3::Hasher::new())
}

/// Get the keyed BLAKE3 content identifier of a file.
///
/// Keyed with the per-backup naming key so the identifier is opaque to anyone
/// without the key, while staying deterministic for deduplication. The hash
/// covers file content only (never name or path), so identical content under
/// different names still deduplicates.
///
/// # Errors
/// Returns an error if the file cannot be opened or read.
pub fn blake3_keyed(file_path: &Path, key: &[u8; 32]) -> Result<String> {
    hash_file(file_path, &mut blake3::Hasher::new_keyed(key))
}

/// Keyed BLAKE3 content identifier of an in-memory buffer (same keying as
/// [`blake3_keyed`]). Lets callers verify re-read bytes against a scanned id
/// without another disk read.
#[must_use]
pub fn blake3_keyed_bytes(bytes: &[u8], key: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(bytes);
    hasher.finalize().to_hex().to_string()
}

/// What tells the copies of a sealed blob from anything else: the length of the
/// blob and the plain BLAKE3 of its bytes. The catalog records it with the key
/// the blob was sealed under. It is a hash of ciphertext, so it says nothing
/// about the content, and checking a copy against it needs no secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobDigest {
    /// The length of the blob, in bytes.
    pub len: u64,
    /// The plain BLAKE3 of the blob.
    pub hash: [u8; 32],
}

impl BlobDigest {
    /// The digest of a sealed blob.
    #[must_use]
    pub fn of(blob: &[u8]) -> Self {
        Self {
            len: length(blob),
            hash: *blake3::hash(blob).as_bytes(),
        }
    }

    /// Whether `bytes` are the blob this is the digest of.
    #[must_use]
    pub fn is_of(&self, bytes: &[u8]) -> bool {
        self.len == length(bytes) && self.hash == *blake3::hash(bytes).as_bytes()
    }
}

/// The length of a buffer as a store gives the size of an object.
fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

fn hash_file(file_path: &Path, hasher: &mut blake3::Hasher) -> Result<String> {
    let mut file = std::fs::File::open(file_path)?;
    let mut buf = vec![0_u8; 65_536].into_boxed_slice();
    loop {
        let size = file.read(&mut buf)?;
        if size == 0 {
            break;
        }
        let chunk = buf
            .get(..size)
            .ok_or_else(|| anyhow::anyhow!("Invalid read buffer size"))?;
        hasher.update(chunk);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_tells_a_blob_from_what_is_not_it() {
        let blob = b"sealed bytes";
        let digest = BlobDigest::of(blob);

        assert_eq!(digest.len, 12);
        assert!(digest.is_of(blob));
        // Shorter, longer, and the same length with one bit changed.
        assert!(!digest.is_of(b"sealed byte"));
        assert!(!digest.is_of(b"sealed bytes."));
        assert!(!digest.is_of(b"sealed bytet"));
        assert!(!BlobDigest::of(b"").is_of(blob));
    }

    fn write_temp(content: &[u8]) -> Result<(tempfile::TempDir, std::path::PathBuf)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("file.bin");
        std::fs::write(&path, content)?;
        Ok((dir, path))
    }

    #[test]
    fn keyed_hash_is_deterministic_for_same_key() -> Result<()> {
        let (_dir, path) = write_temp(b"identical content")?;
        let key = [9u8; 32];

        assert_eq!(blake3_keyed(&path, &key)?, blake3_keyed(&path, &key)?);

        Ok(())
    }

    #[test]
    fn keyed_hash_differs_across_keys_and_from_plain() -> Result<()> {
        let (_dir, path) = write_temp(b"identical content")?;

        let id_a = blake3_keyed(&path, &[1u8; 32])?;
        let id_b = blake3_keyed(&path, &[2u8; 32])?;
        let plain = blake3(&path)?;

        // Same content, different naming keys -> uncorrelatable identifiers.
        assert_ne!(id_a, id_b);
        // Keyed identifier never matches the bare BLAKE3 hash.
        assert_ne!(id_a, plain);

        Ok(())
    }
}
