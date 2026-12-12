//! Sealing the content of a source file as it is read: a part at a time, so
//! that a file of any length takes the same memory.
//!
//! When sealing a blob, what is read goes to the keyed hash that names the
//! content and to the sealer, whose blob is spooled ([`Scratch`]). Whether the
//! file still has the content that was scanned is known at its end, and a blob
//! of something else is dropped there: nothing is stored or recorded before.

// Pack catalogs start using this path when run can write packs.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod chunks;

use crate::{
    storage::spool::{Scratch, Spooled},
    utils::{
        hash::{ContentId, open_plain},
        sealing::{Sealer, WrappedKey},
    },
};
use anyhow::Result;
use std::{
    io::{self, Read, Write},
    path::Path,
};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

/// How much of a source file is read at a time.
const READ_LEN: usize = 64 * 1024;

/// A content that was sealed now: its blob, and the key the blob was sealed
/// under, wrapped. The digest of the blob is that of the spooled blob.
pub(crate) struct Sealed {
    pub blob: Spooled,
    pub key: WrappedKey,
}

/// What reading a source file to seal its content gave.
pub(crate) enum Source {
    /// The file has the content, and this is its blob.
    Sealed(Sealed),
    /// The file is not what was scanned: it has another content now, or it is
    /// no regular file any more.
    Changed,
    /// The file could not be read.
    Unread(io::Error),
}

/// What is needed to seal the content of a backup.
#[derive(Clone)]
pub(crate) struct Sealing {
    pub public_key: PublicKey,
    /// The key that names a content.
    pub naming_key: super::run::NamingKey,
    pub scratch: Scratch,
}

impl Sealing {
    /// Seal the content `id` from the file at `path`, if the file still has
    /// it. This reads the whole file, and is to run where that may take time.
    ///
    /// The file is opened without following a link in its place and without
    /// waiting for one that is no file to be written to; what is opened and is
    /// not a regular file is not read.
    ///
    /// # Errors
    /// Returns an error if the content cannot be sealed or its blob cannot be
    /// kept in the scratch directory. A file that cannot be read, or that is
    /// not what was scanned, is an answer and no error.
    pub(crate) fn seal_file(&self, path: &Path, id: &ContentId) -> Result<Source> {
        let mut file = match open_plain(path) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(Source::Changed),
            Err(err) => return Ok(Source::Unread(err)),
        };

        let mut hasher = blake3::Hasher::new_keyed(&self.naming_key);
        let mut sealer = Sealer::new(self.scratch.spool(), &self.public_key, &id.to_hex())?;
        let mut buffer = Zeroizing::new(vec![0_u8; READ_LEN]);
        loop {
            let size = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(size) => size,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Ok(Source::Unread(err)),
            };
            let part = buffer.get(..size).unwrap_or_default();
            hasher.update(part);
            sealer.write_all(part)?;
        }
        if ContentId::from_bytes(*hasher.finalize().as_bytes()) != *id {
            return Ok(Source::Changed);
        }
        let (spool, key) = sealer.finish()?;

        Ok(Source::Sealed(Sealed {
            blob: spool.finish(),
            key,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::{
        crypto::{content_key_aad, content_keypair, decrypt, open_content},
        hash::{BlobDigest, blake3_keyed_bytes},
    };
    use anyhow::anyhow;
    use bip39::{Language, Mnemonic, WordCount};
    use std::sync::Arc;
    use zeroize::Zeroizing;

    struct Fixture {
        dir: tempfile::TempDir,
        mnemonic: Mnemonic,
        sealing: Sealing,
    }

    fn fixture(in_memory: usize) -> Result<Fixture> {
        let dir = tempfile::tempdir()?;
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch)?;

        Ok(Fixture {
            sealing: Sealing {
                public_key,
                naming_key: Arc::new(Zeroizing::new([7; 32])),
                scratch: Scratch::new(scratch).keeping_in_memory(in_memory),
            },
            dir,
            mnemonic,
        })
    }

    impl Fixture {
        fn id(&self, content: &[u8]) -> ContentId {
            blake3_keyed_bytes(content, &self.sealing.naming_key)
        }

        /// The content that a sealed blob opens to.
        fn opened(&self, sealed: &Sealed, id: &ContentId) -> Result<Vec<u8>> {
            let key = decrypt(
                &sealed.key.wrapped,
                &sealed.key.ephemeral_public_key,
                &self.mnemonic,
                &content_key_aad(&id.to_hex()),
            )?;
            let key: [u8; 32] = key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("bad key length"))?;
            let mut blob = Vec::new();
            sealed.blob.write_to(&mut blob)?;
            assert_eq!(sealed.blob.digest(), BlobDigest::of(&blob));

            Ok(open_content(&blob, &id.to_hex(), &key)?.to_vec())
        }
    }

    /// A file is sealed as the content it has, whether its blob stays in
    /// memory or goes to the scratch directory, and nothing is left there.
    #[test]
    fn a_file_is_sealed_as_it_is_read() -> Result<()> {
        let fixture = fixture(100_000)?;
        for len in [0, 1, 70_000, 300_000] {
            let content: Vec<u8> = {
                use rand::Rng;
                let mut bytes = vec![0_u8; len];
                rand::rng().fill_bytes(&mut bytes);
                bytes
            };
            let path = fixture.dir.path().join("file");
            std::fs::write(&path, &content)?;
            let id = fixture.id(&content);

            let Source::Sealed(sealed) = fixture.sealing.seal_file(&path, &id)? else {
                return Err(anyhow!("{len} bytes were not sealed"));
            };
            assert_eq!(sealed.blob.in_memory().is_some(), len < 100_000, "{len}");
            assert_eq!(fixture.opened(&sealed, &id)?, content, "{len}");
            assert_eq!(
                std::fs::read_dir(fixture.dir.path().join("scratch"))?.count(),
                0
            );
        }

        Ok(())
    }

    /// A file that is not what was scanned gives no blob: another content,
    /// a link to the file, a directory, a pipe (which is not waited for). One
    /// that is not there could not be read.
    #[test]
    fn what_is_not_the_scanned_file_is_not_sealed() -> Result<()> {
        let fixture = fixture(100_000)?;
        let dir = fixture.dir.path();
        let content = b"what was scanned";
        let id = fixture.id(content);

        let path = dir.join("file");
        std::fs::write(&path, b"something else now")?;
        assert!(matches!(
            fixture.sealing.seal_file(&path, &id)?,
            Source::Changed
        ));

        std::fs::write(&path, content)?;
        assert!(matches!(
            fixture.sealing.seal_file(&path, &id)?,
            Source::Sealed(_)
        ));

        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link)?;
        let pipe = dir.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()?
                .success()
        );
        for other in [link.as_path(), dir, pipe.as_path()] {
            assert!(
                matches!(fixture.sealing.seal_file(other, &id)?, Source::Changed),
                "{}",
                other.display()
            );
        }

        assert!(matches!(
            fixture.sealing.seal_file(&dir.join("missing"), &id)?,
            Source::Unread(_)
        ));

        Ok(())
    }
}
