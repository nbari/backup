//! Spools for objects on their way to destinations and for manifest rows.
//!
//! An object is written to a [`Spool`] as it is sealed or read in parts.
//! A short one stays in memory. One that is longer than [`SPOOL_MEMORY`] goes
//! to a file in the scratch directory, which has no name there by the time
//! anything is written to it: nothing is left of it when the process ends,
//! however it ends. Pack bodies are sealed. Scratch also holds unencrypted
//! chunk hashes and lengths for manifests.
//!
//! The object's digest is taken while it is written, so what is spooled is
//! known by its length and hash without being read again. A scratch that
//! feeds an S3 destination also takes the SHA-256 of each part of an object as
//! it is written ([`Scratch::digesting_parts`]): a request is signed with the
//! SHA-256 of its body, and a part is then read once, to be sent.

use crate::utils::{
    format::escaped_path,
    hash::{BlobDigest, BlobDigester},
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::File,
    io::{self, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// How much a regular spool holds in memory before it goes to a file.
pub const SPOOL_MEMORY: usize = 4 << 20;

pub(crate) const FALLBACK_PREFIX: &str = ".backup-spool.";

/// How much is read of a spooled file at a time.
const COPY_LEN: usize = 64 * 1024;

/// The process-wide space for pack bodies, including packs ready to send.
/// It excludes about one chunk, its compressed and sealed copy, and the
/// zstd context per builder.
pub(crate) const PACK_MEMORY: usize = 256 << 20;
static PACK_MEMORY_LEFT: AtomicUsize = AtomicUsize::new(PACK_MEMORY);

/// Makes the names of the files that have one for a moment unique in a
/// process.
static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// The directory for objects spooled on disk.
#[derive(Clone, Debug)]
pub struct Scratch {
    directory: Arc<Path>,
    in_memory: usize,
    pack_budget: PackBudget,
    /// The length of the parts whose SHA-256 is taken, when it is.
    parts: Option<u64>,
    #[cfg(test)]
    full_writes: bool,
}

impl Scratch {
    /// Objects are kept in files in `directory`, which must be writable.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: Arc::from(directory.into()),
            in_memory: SPOOL_MEMORY,
            pack_budget: PackBudget::Process,
            parts: None,
            #[cfg(test)]
            full_writes: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_pack_budget(directory: impl Into<PathBuf>, bytes: usize) -> Self {
        Self {
            pack_budget: PackBudget::Isolated(Arc::new(AtomicUsize::new(bytes))),
            ..Self::new(directory)
        }
    }

    #[cfg(test)]
    pub(crate) fn pack_memory_left(&self) -> usize {
        self.pack_budget.available().load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn full_writes(directory: impl Into<PathBuf>) -> Self {
        Self {
            full_writes: true,
            ..Self::with_pack_budget(directory, 0).keeping_in_memory(0)
        }
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn memory_limit(&self) -> usize {
        self.in_memory
    }

    /// Objects are kept in files of `directory`, which is checked: a file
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

    /// The same directory, with another length up to which an object stays in
    /// memory.
    #[must_use]
    pub fn keeping_in_memory(mut self, len: usize) -> Self {
        self.in_memory = len;
        self
    }

    /// The same directory, and the SHA-256 of each `part` bytes of an object
    /// taken as it is written (the last part may be shorter).
    #[must_use]
    pub fn digesting_parts(mut self, part: u64) -> Self {
        self.parts = Some(part.max(1));
        self
    }

    /// An empty spool that starts in memory.
    #[must_use]
    pub fn spool(&self) -> Spool {
        self.spool_into(Body::Memory(Vec::new(), None))
    }

    pub(crate) fn bounded_spool(&self, max: usize) -> Spool {
        self.clone()
            .keeping_in_memory(self.in_memory.min(max))
            .spool()
    }

    /// Reserve `max` bytes from the process-wide budget, or start on disk.
    /// A pack that outgrows its reservation spills to disk.
    pub(crate) fn pack_spool(&self, max: usize) -> io::Result<Spool> {
        let reserved = self
            .pack_budget
            .available()
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(max)
            })
            .is_ok();
        if reserved {
            let share = PackMemory {
                budget: self.pack_budget.clone(),
                len: max,
                max: None,
            };
            // Reserve once so growing a pack never needs two allocations.
            // An address-space limit can prevent an allocation even with
            // room in the pack budget. Give back the reservation and spill.
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(max).is_ok() {
                return Ok(self.spool_into(Body::Memory(bytes, Some(share))));
            }
        }
        Ok(self.spool_into(Body::File(self.file()?)))
    }

    /// A pack that takes budget as it grows, spilling if a write cannot fit.
    pub(crate) fn growing_pack_spool(&self, max: usize) -> Spool {
        self.spool_into(Body::Memory(
            Vec::new(),
            Some(PackMemory {
                budget: self.pack_budget.clone(),
                len: 0,
                max: Some(max),
            }),
        ))
    }

    fn spool_into(&self, body: Body) -> Spool {
        Spool {
            scratch: self.clone(),
            body,
            digester: BlobDigester::default(),
            parts: self.parts.map(PartDigester::new),
        }
    }

    /// A file of the scratch directory that has no name: it is gone when it
    /// is closed.
    pub(crate) fn file(&self) -> io::Result<File> {
        self.unnamed_file().map_err(|err| self.trouble(err))
    }

    /// Add the temporary directory to an error from its file.
    fn trouble(&self, err: io::Error) -> io::Error {
        scratch_file_error(&self.directory, err)
    }

    fn write(&self, file: &mut File, bytes: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        if self.full_writes {
            return Err(self.trouble(io::Error::from_raw_os_error(libc::ENOSPC)));
        }
        file.write(bytes).map_err(|err| self.trouble(err))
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
            "{FALLBACK_PREFIX}{}.{}.{:016x}",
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

#[derive(Debug)]
pub(crate) struct ScratchFileError {
    directory: String,
    cause: io::Error,
}

fn scratch_file_error(directory: &Path, cause: io::Error) -> io::Error {
    io::Error::new(
        cause.kind(),
        ScratchFileError {
            directory: escaped_path(directory),
            cause,
        },
    )
}

impl fmt::Display for ScratchFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot keep a temporary file in the temporary directory {}: {}",
            self.directory, self.cause
        )?;
        if matches!(self.cause.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
            f.write_str(" (the disk or quota on this machine is out of space, not a destination)")?;
        }
        Ok(())
    }
}

impl std::error::Error for ScratchFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

#[cfg(test)]
#[test]
fn a_full_spool_keeps_its_directory_and_the_unrecorded_version_notice() {
    let scratch = Scratch::new("/test/full-scratch");
    let err = scratch.trouble(io::Error::from_raw_os_error(libc::ENOSPC));
    let err = crate::db::space::configuration(err.into(), Path::new("/test/catalog"));
    let shown = format!("{:#}", crate::db::space::unrecorded(err));
    assert!(
        shown.contains("temporary directory /test/full-scratch"),
        "{shown}"
    );
    assert!(!shown.contains("/test/catalog"), "{shown}");
    assert!(shown.contains("No new version was recorded"), "{shown}");
}

#[derive(Clone, Debug)]
enum PackBudget {
    Process,
    #[cfg(test)]
    Isolated(Arc<AtomicUsize>),
}

impl PackBudget {
    fn available(&self) -> &AtomicUsize {
        match self {
            Self::Process => &PACK_MEMORY_LEFT,
            #[cfg(test)]
            Self::Isolated(available) => available,
        }
    }
}

/// A builder holds space for a full pack. A finished pack holds only the
/// space it uses until its last reader drops it.
struct PackMemory {
    budget: PackBudget,
    len: usize,
    max: Option<usize>,
}

impl PackMemory {
    fn grow(&mut self, bytes: &mut Vec<u8>, needed: usize) -> bool {
        if needed <= self.len {
            return true;
        }
        let Some(max) = self.max else {
            return false;
        };
        if needed > max {
            return false;
        }
        // Geometric growth avoids reallocating for each small encoding. If
        // there is only room for the next write, reserve just that much.
        for capacity in [needed.max(self.len.saturating_mul(2).min(max)), needed] {
            if self
                .budget
                .available()
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(capacity)
                })
                .is_ok()
            {
                // A reallocation can hold both buffers until the copy finishes.
                let reserved = bytes.try_reserve_exact(capacity - bytes.len()).is_ok();
                self.budget.available().fetch_add(
                    if reserved { self.len } else { capacity },
                    Ordering::Relaxed,
                );
                if reserved {
                    self.len = capacity;
                    return true;
                }
                break;
            }
        }
        false
    }

    fn shrink_to(&mut self, len: usize) {
        self.budget
            .available()
            .fetch_add(self.len - len, Ordering::Relaxed);
        self.len = len;
    }
}

impl Drop for PackMemory {
    fn drop(&mut self) {
        self.budget
            .available()
            .fetch_add(self.len, Ordering::Relaxed);
    }
}

/// Where the spool keeps its bytes.
enum Body {
    Memory(Vec<u8>, Option<PackMemory>),
    File(File),
}

/// An object that is being written: see [`Scratch::spool`].
pub struct Spool {
    scratch: Scratch,
    body: Body,
    digester: BlobDigester,
    parts: Option<PartDigester>,
}

impl Spool {
    #[cfg(test)]
    pub(crate) fn holds_pack_memory(&self) -> bool {
        matches!(&self.body, Body::Memory(_, Some(share)) if share.len > 0)
    }

    fn reserve_pack_append(&mut self, len: usize) -> bool {
        if let Body::Memory(bytes, Some(share)) = &mut self.body {
            let needed = bytes.len().saturating_add(len);
            return share.grow(bytes, needed);
        }
        true
    }

    /// Append one complete encoding at the committed end of a pack. On
    /// failure the digest and logical length still describe its valid prefix.
    /// Pack encodings always use positional writes, so a partial write can
    /// be overwritten on retry and any tail past the digest stays unread.
    pub(crate) fn append_encoding(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> {
        match &mut self.body {
            Body::Memory(held, Some(share))
                if held.len().saturating_add(bytes.len()) <= share.len =>
            {
                held.extend_from_slice(bytes);
            }
            Body::Memory(held, _) => {
                let file = self.scratch.file()?;
                file.write_all_at(held, 0)
                    .and_then(|()| file.write_all_at(bytes, offset))
                    .map_err(|err| self.scratch.trouble(err))?;
                self.body = Body::File(file);
            }
            Body::File(file) => file
                .write_all_at(bytes, offset)
                .map_err(|err| self.scratch.trouble(err))?,
        }
        self.digest_bytes(bytes)
    }

    fn digest_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.digester.write_all(bytes)?;
        if let Some(parts) = &mut self.parts {
            parts.take(bytes);
        }
        Ok(())
    }

    /// The object that was written, with its digest.
    #[must_use]
    pub fn finish(mut self) -> Spooled {
        if let Body::Memory(bytes, Some(share)) = &mut self.body {
            bytes.shrink_to_fit();
            share.shrink_to(bytes.capacity());
        }
        Spooled {
            digest: self.digester.digest(),
            directory: Some(self.scratch.directory),
            body: Arc::new(self.body),
            parts: self.parts.map(|parts| Arc::new(parts.finish())),
        }
    }
}

/// The SHA-256 of each part of an object, in order: every part but the last is
/// `part` bytes long, and an empty object has one empty part.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartDigests {
    pub part: u64,
    pub sha256: Vec<[u8; 32]>,
}

/// Takes the SHA-256 of each part of what is written.
struct PartDigester {
    part: u64,
    filled: u64,
    hasher: Sha256,
    done: Vec<[u8; 32]>,
}

impl PartDigester {
    fn new(part: u64) -> Self {
        Self {
            part,
            filled: 0,
            hasher: Sha256::new(),
            done: Vec::new(),
        }
    }

    fn take(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let room = usize::try_from(self.part - self.filled).unwrap_or(usize::MAX);
            let (now, rest) = bytes.split_at(room.min(bytes.len()));
            self.hasher.update(now);
            self.filled += u64::try_from(now.len()).unwrap_or(u64::MAX);
            if self.filled == self.part {
                self.done.push(self.hasher.finalize_reset().into());
                self.filled = 0;
            }
            bytes = rest;
        }
    }

    fn finish(mut self) -> PartDigests {
        if self.filled > 0 || self.done.is_empty() {
            self.done.push(self.hasher.finalize().into());
        }
        PartDigests {
            part: self.part,
            sha256: self.done,
        }
    }
}

/// The digest is of what was taken: what `write` says it wrote. A spool that
/// could not go to a file is as it was before.
impl Write for Spool {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.reserve_pack_append(bytes.len());
        let taken = match &mut self.body {
            Body::Memory(held, memory)
                if held.len().saturating_add(bytes.len())
                    <= memory
                        .as_ref()
                        .map_or(self.scratch.in_memory, |share| share.len) =>
            {
                held.extend_from_slice(bytes);
                bytes.len()
            }
            Body::Memory(held, _) => {
                let mut file = self.scratch.file()?;
                file.write_all(held)
                    .map_err(|err| self.scratch.trouble(err))?;
                let taken = self.scratch.write(&mut file, bytes)?;
                self.body = Body::File(file);
                taken
            }
            Body::File(file) => self.scratch.write(file, bytes)?,
        };
        let taken = bytes.get(..taken).unwrap_or_default();
        self.digest_bytes(taken)?;
        let taken = taken.len();

        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An object and its digest. Clones share the bytes, which are held in memory
/// or in an unnamed file.
#[derive(Clone)]
pub struct Spooled {
    body: Arc<Body>,
    directory: Option<Arc<Path>>,
    digest: BlobDigest,
    parts: Option<Arc<PartDigests>>,
}

impl Spooled {
    /// An object that is in memory already.
    #[must_use]
    pub fn of(blob: Vec<u8>) -> Self {
        Self {
            digest: BlobDigest::of(&blob),
            directory: None,
            body: Arc::new(Body::Memory(blob, None)),
            parts: None,
        }
    }

    /// The SHA-256 of each part, if taken while writing the object.
    #[must_use]
    pub fn part_digests(&self) -> Option<&PartDigests> {
        self.parts.as_deref()
    }

    /// Read the object from `offset` into `buf`, as far as both go: how many
    /// bytes were read, 0 at its end. By position, so it can be read from
    /// several places at once.
    ///
    /// # Errors
    /// Returns an error if the file holding the object cannot be read.
    pub fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let left = self.digest.len.saturating_sub(offset);
        let len = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let Some(buf) = buf.get_mut(..len) else {
            return Ok(0);
        };
        match &*self.body {
            Body::Memory(blob, _) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                let part = blob.get(start..).unwrap_or_default();
                let len = part.len().min(buf.len());
                buf.get_mut(..len)
                    .unwrap_or_default()
                    .copy_from_slice(part.get(..len).unwrap_or_default());
                Ok(len)
            }
            Body::File(file) => loop {
                match file.read_at(buf, offset) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    read => return read.map_err(|err| self.read_error(err)),
                }
            },
        }
    }

    /// The length and the hash of the object.
    #[must_use]
    pub fn digest(&self) -> BlobDigest {
        self.digest
    }

    /// The object's bytes, when they are in memory.
    #[must_use]
    pub fn in_memory(&self) -> Option<&[u8]> {
        match &*self.body {
            Body::Memory(blob, _) => Some(blob),
            Body::File(_) => None,
        }
    }

    /// Write the whole object to `out`. It is read by position,
    /// so it can be written to several places at once.
    ///
    /// # Errors
    /// Returns an error if the object cannot be read in full,
    /// or if `out` cannot be written to.
    pub fn write_to<W: Write + ?Sized>(&self, out: &mut W) -> io::Result<()> {
        if let Some(blob) = self.in_memory() {
            return out.write_all(blob);
        }

        let mut buffer = vec![0_u8; COPY_LEN];
        let mut offset = 0_u64;
        while offset < self.digest.len {
            let size = self.read_at(&mut buffer, offset)?;
            if size == 0 {
                return Err(self.read_error(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "a spooled blob ends before its length",
                )));
            }
            let part = buffer.get(..size).unwrap_or_default();
            out.write_all(part)?;
            offset = offset.saturating_add(u64::try_from(part.len()).unwrap_or(u64::MAX));
        }

        Ok(())
    }

    fn read_error(&self, err: io::Error) -> io::Error {
        match &self.directory {
            Some(directory) => scratch_file_error(directory, err),
            None => err,
        }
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

    #[test]
    fn separate_scratch_directories_use_the_same_process_budget() -> Result<()> {
        let first = tempfile::tempdir()?;
        let second = tempfile::tempdir()?;
        let first = Scratch::new(first.path());
        let second = Scratch::ready(second.path())?;
        assert!(std::ptr::eq(
            first.pack_budget.available(),
            second.pack_budget.available()
        ));
        Ok(())
    }

    #[test]
    fn a_refused_pack_allocation_spills_and_returns_its_reservation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::with_pack_budget(dir.path(), usize::MAX);
        let mut pack = scratch.pack_spool(usize::MAX)?;
        pack.write_all(b"spilled pack")?;
        let pack = pack.finish();
        assert_eq!(pack.in_memory(), None);
        assert_eq!(scratch.pack_memory_left(), usize::MAX);
        let mut bytes = Vec::new();
        pack.write_to(&mut bytes)?;
        assert_eq!(bytes, b"spilled pack");
        Ok(())
    }

    #[test]
    fn a_pack_spills_and_gives_back_its_memory_share() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::with_pack_budget(dir.path(), 100);
        let mut first = scratch.pack_spool(70)?;
        let mut second = scratch.pack_spool(70)?;
        first.write_all(&[1; 25])?;
        second.write_all(b"short")?;
        assert_eq!(scratch.pack_memory_left(), 30);
        assert_eq!(second.finish().in_memory(), None);

        let first = first.finish();
        assert_eq!(scratch.pack_memory_left(), 75);
        let mut third = scratch.pack_spool(70)?;
        third.write_all(&[2; 70])?;
        assert_eq!(scratch.pack_memory_left(), 5);
        third.write_all(&[3])?;
        assert_eq!(scratch.pack_memory_left(), 75);
        let spilled = third.finish();
        assert_eq!(spilled.in_memory(), None);
        let mut bytes = Vec::new();
        spilled.write_to(&mut bytes)?;
        assert_eq!(bytes, [[2; 70].as_slice(), &[3]].concat());

        let queued = first.clone();
        drop(first);
        assert_eq!(scratch.pack_memory_left(), 75);
        drop(queued);
        assert_eq!(scratch.pack_memory_left(), 100);
        Ok(())
    }

    /// The SHA-256 of each part is that of the part's bytes, however the
    /// blob was written to the spool, in memory or in a file; an empty blob
    /// has one empty part, and a blob that ends at a part's end has no empty
    /// part after it. `read_at` reads the blob by position.
    #[test]
    fn the_parts_of_a_blob_are_digested_as_it_is_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let scratch = Scratch::new(dir.path())
            .keeping_in_memory(1000)
            .digesting_parts(300);
        for len in [0, 1, 299, 300, 301, 900, 1001, 5000] {
            let blob = blob(len);
            for piece in [1, 7, 300, 4096] {
                let spooled = spooled(&scratch, &blob, piece)?;
                let parts = spooled.part_digests().map(|parts| parts.sha256.clone());
                let wanted: Vec<[u8; 32]> = if blob.is_empty() {
                    vec![Sha256::digest(b"").into()]
                } else {
                    blob.chunks(300)
                        .map(|part| Sha256::digest(part).into())
                        .collect()
                };
                assert_eq!(parts, Some(wanted), "{len} by {piece}");
                let mut buf = vec![0; 123];
                let mut read = Vec::new();
                let mut offset = 0_u64;
                loop {
                    let n = spooled.read_at(&mut buf, offset)?;
                    if n == 0 {
                        break;
                    }
                    read.extend_from_slice(buf.get(..n).unwrap_or_default());
                    offset += u64::try_from(n)?;
                }
                assert_eq!(read, blob, "{len} by {piece}");
                assert_eq!(spooled.read_at(&mut buf, offset + 10)?, 0);
            }
        }
        assert!(
            Scratch::new(dir.path())
                .spool()
                .finish()
                .part_digests()
                .is_none()
        );
        Ok(())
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
        assert!(err.to_string().contains("temporary file"), "{err}");

        // What was not taken is not in it, nor in its digest.
        spool.write_all(b"then")?;
        let spooled = spool.finish();
        assert_eq!(spooled.digest(), BlobDigest::of(b"firstthen"));
        let mut written = Vec::new();
        spooled.write_to(&mut written)?;
        assert_eq!(written, b"firstthen");

        Ok(())
    }

    #[tokio::test]
    async fn create_spooled_names_scratch_for_a_short_file_backed_spool() -> Result<()> {
        use crate::storage::{BlobStore, ObjectKey, local::LocalStore};

        let root = tempfile::tempdir()?;
        let dir = root.path().join("scratch\nhere");
        let destination = root.path().join("destination");
        std::fs::create_dir(&dir)?;
        std::fs::create_dir(&destination)?;
        let scratch = Scratch::new(&dir).keeping_in_memory(0);
        let mut spool = scratch.spool();
        spool.write_all(b"sealed")?;
        let Body::File(file) = &spool.body else {
            anyhow::bail!("the spool did not spill");
        };
        file.set_len(0)?;
        let blob = spool.finish();
        let key = ObjectKey::CatalogPiece(blob.digest());
        let store = LocalStore::new(&destination);
        let Err(err) = store.create_spooled(&key, &blob).await else {
            anyhow::bail!("the truncated spool was accepted");
        };
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof)
        );
        let shown = format!("{err:#}");
        assert!(
            shown.contains(&format!("temporary directory {}", escaped_path(&dir))),
            "{shown}"
        );
        assert!(shown.contains("ends before its length"), "{shown}");
        assert!(!shown.contains(&escaped_path(&destination)), "{shown}");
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
