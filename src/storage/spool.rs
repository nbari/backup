//! Sealed blobs on their way: from the source to the destinations, or from one
//! destination to the others.
//!
//! A blob is written to a [`Spool`] as it is sealed or read, a part at a time.
//! A short one stays in memory. One that is longer than [`SPOOL_MEMORY`] goes
//! to a file in the scratch directory, which has no name there by the time
//! anything is written to it: nothing is left of it when the process ends,
//! however it ends. What is kept is sealed, so the scratch directory holds
//! nothing that a destination does not get as well.
//!
//! The digest of the blob is taken while it is written, so what is spooled is
//! known by its length and hash without being read again.

use crate::utils::{
    format::escaped_path,
    hash::{BlobDigest, BlobDigester},
};
use std::{
    fs::File,
    io::{self, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// How much of a blob is kept in memory before it goes to a file.
pub const SPOOL_MEMORY: usize = 4 << 20;

/// How much is read of a spooled file at a time.
const COPY_LEN: usize = 64 * 1024;

/// Makes the names of the files that have one for a moment unique in a
/// process.
static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// The directory where blobs that are too long for memory are kept while they
/// are on their way.
#[derive(Clone, Debug)]
pub struct Scratch {
    directory: Arc<Path>,
    in_memory: usize,
}

impl Scratch {
    /// Blobs are kept in files of `directory`, which is there and can be
    /// written to.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: Arc::from(directory.into()),
            in_memory: SPOOL_MEMORY,
        }
    }

    /// Blobs are kept in files of `directory`, which is checked: a file
    /// without a name is made there and dropped, so a directory that is not
    /// there or cannot be written to is told before any work is done.
    ///
    /// # Errors
    /// Returns an error, which names the directory, if no file can be kept
    /// there.
    pub fn ready(directory: impl Into<PathBuf>) -> io::Result<Self> {
        let scratch = Self::new(directory);
        drop(scratch.file()?);
        Ok(scratch)
    }

    /// The same directory, with another length up to which a blob stays in
    /// memory.
    #[must_use]
    pub fn keeping_in_memory(mut self, len: usize) -> Self {
        self.in_memory = len;
        self
    }

    /// Something to write a blob to.
    #[must_use]
    pub fn spool(&self) -> Spool {
        Spool {
            scratch: self.clone(),
            body: Body::Memory(Vec::new()),
            digester: BlobDigester::default(),
        }
    }

    /// A file of the scratch directory that has no name: it is gone when it
    /// is closed.
    fn file(&self) -> io::Result<File> {
        self.unnamed_file().map_err(|err| self.trouble(&err))
    }

    /// `err`, said of keeping a blob in this directory.
    fn trouble(&self, err: &io::Error) -> io::Error {
        io::Error::new(
            err.kind(),
            format!(
                "cannot keep a blob in the temporary directory {}: {err}",
                escaped_path(&self.directory)
            ),
        )
    }

    fn unnamed_file(&self) -> io::Result<File> {
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{Mode, OFlags};

            // Made without a name where the filesystem can do that.
            let flags = OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC;
            if let Ok(file) = rustix::fs::open(&*self.directory, flags, Mode::RUSR | Mode::WUSR) {
                return Ok(File::from(file));
            }
        }

        // Made with a name that is taken away at once. A file whose name
        // cannot be taken away is not written to: it would stay. (The name
        // is one that a process which was killed in between did not leave.)
        let name = format!(
            ".backup-spool.{}.{}.{:016x}",
            std::process::id(),
            SPOOL_SEQ.fetch_add(1, Ordering::Relaxed),
            rand::random::<u64>()
        );
        let path = self.directory.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path)?;
        // Nothing is written to it yet: what is left of a name that cannot be
        // removed is an empty file, which is said.
        std::fs::remove_file(&path).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("cannot remove {} again: {err}", escaped_path(&path)),
            )
        })?;

        Ok(file)
    }
}

/// Where the bytes of a blob are.
enum Body {
    Memory(Vec<u8>),
    File(File),
}

/// A blob that is being written: see [`Scratch::spool`].
pub struct Spool {
    scratch: Scratch,
    body: Body,
    digester: BlobDigester,
}

impl Spool {
    /// The blob that was written, with its digest.
    #[must_use]
    pub fn finish(self) -> Spooled {
        Spooled {
            digest: self.digester.digest(),
            body: Arc::new(self.body),
        }
    }
}

/// The digest is of what was taken: what `write` says it wrote. A spool that
/// could not go to a file is as it was before.
impl Write for Spool {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let taken = match &mut self.body {
            Body::Memory(held)
                if held.len().saturating_add(bytes.len()) <= self.scratch.in_memory =>
            {
                held.extend_from_slice(bytes);
                bytes.len()
            }
            Body::Memory(held) => {
                let mut file = self.scratch.file()?;
                file.write_all(held)
                    .map_err(|err| self.scratch.trouble(&err))?;
                let taken = file
                    .write(bytes)
                    .map_err(|err| self.scratch.trouble(&err))?;
                self.body = Body::File(file);
                taken
            }
            Body::File(file) => file
                .write(bytes)
                .map_err(|err| self.scratch.trouble(&err))?,
        };
        self.digester
            .write_all(bytes.get(..taken).unwrap_or_default())?;

        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A sealed blob that is at hand, in memory or in a file without a name, and
/// its digest. A clone is the same blob, not a copy of it.
#[derive(Clone)]
pub struct Spooled {
    body: Arc<Body>,
    digest: BlobDigest,
}

impl Spooled {
    /// A blob that is in memory already.
    #[must_use]
    pub fn of(blob: Vec<u8>) -> Self {
        Self {
            digest: BlobDigest::of(&blob),
            body: Arc::new(Body::Memory(blob)),
        }
    }

    /// The length and the hash of the blob.
    #[must_use]
    pub fn digest(&self) -> BlobDigest {
        self.digest
    }

    /// The blob, when it is in memory.
    #[must_use]
    pub fn in_memory(&self) -> Option<&[u8]> {
        match &*self.body {
            Body::Memory(blob) => Some(blob),
            Body::File(_) => None,
        }
    }

    /// Write the whole blob to `out`. It is read from where it is by position,
    /// so it can be written to several places at once.
    ///
    /// # Errors
    /// Returns an error if the blob cannot be read as long as it was written,
    /// or if `out` cannot be written to.
    pub fn write_to<W: Write + ?Sized>(&self, out: &mut W) -> io::Result<()> {
        let file = match &*self.body {
            Body::Memory(blob) => return out.write_all(blob),
            Body::File(file) => file,
        };

        let mut buffer = vec![0_u8; COPY_LEN];
        let mut offset = 0_u64;
        while offset < self.digest.len {
            let size = match file.read_at(&mut buffer, offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "a spooled blob ends before its length",
                    ));
                }
                Ok(size) => size,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            let left = usize::try_from(self.digest.len - offset).unwrap_or(usize::MAX);
            let part = buffer.get(..size.min(left)).unwrap_or_default();
            out.write_all(part)?;
            offset = offset.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    /// The blob of `len` bytes that the tests spool.
    fn blob(len: usize) -> Vec<u8> {
        (0..=250_u8).cycle().take(len).collect()
    }

    fn spooled(scratch: &Scratch, blob: &[u8], piece: usize) -> Result<Spooled> {
        let mut spool = scratch.spool();
        for part in blob.chunks(piece) {
            spool.write_all(part)?;
        }
        Ok(spool.finish())
    }

    /// A blob comes back as it was written, with its digest, from memory up
    /// to the limit and from a file past it; and the file has no name.
    #[test]
    fn a_blob_is_kept_in_memory_or_in_a_file_without_a_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::new(dir.path()).keeping_in_memory(1000);

        for (len, in_memory) in [
            (0, true),
            (1, true),
            (1000, true),
            (1001, false),
            (200_000, false),
        ] {
            let blob = blob(len);
            for piece in [1, 7, 999, 1000, 70_000] {
                if len > 10_000 && piece < 999 {
                    continue;
                }
                let spooled = spooled(&scratch, &blob, piece)?;
                assert_eq!(spooled.digest(), BlobDigest::of(&blob), "{len} {piece}");
                assert_eq!(spooled.in_memory().is_some(), in_memory, "{len} {piece}");
                if in_memory {
                    assert_eq!(spooled.in_memory(), Some(blob.as_slice()));
                }
                // Twice, and from a clone: it is read by position.
                for copy in [spooled.clone(), spooled] {
                    let mut out = Vec::new();
                    copy.write_to(&mut out)?;
                    assert_eq!(out, blob, "{len} {piece}");
                }
                // Nothing is to be seen in the scratch directory meanwhile.
                assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
            }
        }

        Ok(())
    }

    /// A blob that has to go to a file where none can be made is an error
    /// that names the scratch directory, and one that stays in memory is not.
    #[test]
    fn a_scratch_directory_that_is_not_there_is_an_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::new(dir.path().join("missing")).keeping_in_memory(10);

        assert_eq!(
            spooled(&scratch, b"short", 5)?.digest(),
            BlobDigest::of(b"short")
        );
        let mut spool = scratch.spool();
        spool.write_all(b"first")?;
        let Err(err) = spool.write_all(b"longer than that") else {
            return Err(anyhow::anyhow!("a file was made in no directory"));
        };
        assert!(err.to_string().contains("temporary directory"), "{err}");

        // What was not taken is not in it, nor in its digest.
        spool.write_all(b"then")?;
        let spooled = spool.finish();
        assert_eq!(spooled.digest(), BlobDigest::of(b"firstthen"));
        let mut written = Vec::new();
        spooled.write_to(&mut written)?;
        assert_eq!(written, b"firstthen");

        Ok(())
    }

    /// A blob that is in memory already is one with its digest.
    #[test]
    fn a_blob_at_hand_is_spooled_as_it_is() {
        let spooled = Spooled::of(b"sealed".to_vec());
        assert_eq!(spooled.digest(), BlobDigest::of(b"sealed"));
        assert_eq!(spooled.in_memory(), Some(&b"sealed"[..]));
    }
}
