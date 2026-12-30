use super::{
    chunk::ChunkHash,
    cutter::{Cutter, FastCdc, gear_table},
};
use crate::utils::stat::{Observed, Signature};
use anyhow::{Result, anyhow};
use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read},
    os::{fd::BorrowedFd, unix::fs::OpenOptionsExt},
    path::Path,
    time::SystemTime,
};
use zeroize::Zeroizing;

pub(super) fn derived<const N: usize>(context: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; N];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Get the plain BLAKE3 hash of a file.
///
/// Use this for non-identity integrity checks. Content identifiers stored in the
/// catalog use [`blake3_keyed`] so they reveal nothing without the naming key.
///
/// # Errors
/// Returns an error if the file cannot be opened or read.
pub fn blake3(file_path: &Path) -> Result<String> {
    Ok(hash_file(file_path, &mut blake3::Hasher::new())?
        .to_hex()
        .to_string())
}

/// The identity of a content under the current chunking profile.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ContentId {
    Empty,
    One(ChunkHash),
    Many(ContentHash),
}

/// The keyed digest of a whole multi-chunk content.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    pub(crate) fn hasher(naming_key: &[u8; 32]) -> blake3::Hasher {
        let key = Zeroizing::new(blake3::derive_key("backup 1 content id", naming_key));
        blake3::Hasher::new_keyed(&key)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ContentId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::Many(ContentHash(bytes))
    }

    #[must_use]
    pub(crate) const fn form(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Many(_) => 2,
        }
    }

    pub(crate) const fn digest(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Empty => None,
            Self::One(hash) => Some(hash.as_bytes()),
            Self::Many(hash) => Some(hash.as_bytes()),
        }
    }

    pub(crate) fn hasher(self, naming_key: &[u8; 32]) -> Option<blake3::Hasher> {
        match self {
            Self::Empty => None,
            Self::One(_) => Some(blake3::Hasher::new_keyed(naming_key)),
            Self::Many(_) => Some(ContentHash::hasher(naming_key)),
        }
    }

    pub(crate) fn matches(self, hasher: Option<&blake3::Hasher>) -> bool {
        match (self, hasher) {
            (Self::Empty, None) => true,
            (Self::One(expected), Some(hasher)) => {
                expected == ChunkHash::from_bytes(*hasher.finalize().as_bytes())
            }
            (Self::Many(expected), Some(hasher)) => {
                expected == ContentHash(*hasher.finalize().as_bytes())
            }
            _ => false,
        }
    }

    /// The id in 64 lowercase hexadecimal digits.
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.digest()
            .map_or_else(|| "empty".to_owned(), hex::encode)
    }

    /// An id for a test to stand for a content: the plain BLAKE3 of `label`.
    #[cfg(test)]
    #[must_use]
    pub fn named(label: &str) -> Self {
        Self::One(ChunkHash::from_bytes(
            *blake3::hash(label.as_bytes()).as_bytes(),
        ))
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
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
pub fn blake3_keyed(file_path: &Path, key: &[u8; 32]) -> Result<ContentId> {
    Ok(hash_observed(file_path, key)?.id)
}

/// A file read for its content id, and what it was when it was read.
#[derive(Clone, Copy, Debug)]
pub struct Hashed {
    /// The keyed id of the bytes read.
    pub id: ContentId,
    /// The file as its open descriptor said before it was read.
    pub observed: Observed,
    /// Whether it may change again without its signature showing it (see
    /// [`Observed::is_racy`]).
    pub racy: bool,
    /// Whether it changed while it was read: its size or times moved, what
    /// was read is not the size it had, or its path names another file by
    /// the end of the read (a directory on the way was replaced). What was
    /// read is no snapshot of the file at that path.
    pub torn: bool,
}

/// Read the regular file at `file_path` for its keyed content id, with the
/// signature of its open descriptor from before the read, the one a later scan
/// is to compare. The file is opened as [`open_plain`] opens it.
///
/// # Errors
/// Returns an error if the file cannot be opened or read, or what is there is
/// not a regular file.
pub fn hash_observed(file_path: &Path, key: &[u8; 32]) -> Result<Hashed> {
    let Some(file) = open_plain(file_path)? else {
        return Err(anyhow!("not a regular file any more"));
    };
    // The descriptor stays the file it opened, whatever happens to the path:
    // the path is looked up again, without following a link.
    hash_opened(file, key, || {
        std::fs::symlink_metadata(file_path)
            .ok()
            .map(|now| Observed::of(&now).signature)
    })
}

/// Read the regular file `name` of the open `directory`, as
/// [`hash_observed`] reads a file at a path: opened from the directory, never
/// through a link, and torn when `name` names another file there by the end
/// of the read. A directory on the way that is replaced meanwhile changes
/// nothing of what is read.
///
/// # Errors
/// Returns an error if the file cannot be opened or read, or what is there is
/// not a regular file.
pub fn hash_observed_at(directory: BorrowedFd<'_>, name: &OsStr, key: &[u8; 32]) -> Result<Hashed> {
    let Some(file) = open_plain_at(directory, name)? else {
        return Err(anyhow!("not a regular file any more"));
    };
    hash_opened(file, key, || {
        rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .map(|now| Observed::of_stat(&now).signature)
    })
}

/// Read the open `file` for its keyed content id; `at_path` tells what the
/// file's name names by the end of the read.
fn hash_opened(
    mut file: File,
    key: &[u8; 32],
    at_path: impl FnOnce() -> Option<Signature>,
) -> Result<Hashed> {
    let observation = ReadObservation::before(&file)?;
    let (id, size) = hash_read(&mut file, key)?;
    Ok(observation.finish(&file, id, size, at_path)?)
}

/// Keep the descriptor's observation from before a read and check for changes
/// when the reader has reached EOF.
#[derive(Debug)]
pub(crate) struct ReadObservation {
    pub observed: Observed,
    clock: SystemTime,
}

impl ReadObservation {
    pub(crate) fn before(file: &File) -> io::Result<Self> {
        let clock = SystemTime::now();
        Ok(Self {
            observed: super::stat::EntryStat::held(std::os::fd::AsFd::as_fd(file))?.observed,
            clock,
        })
    }

    pub(crate) fn clock(&self) -> SystemTime {
        self.clock
    }

    pub(crate) fn finish(
        self,
        file: &File,
        id: ContentId,
        size: u64,
        at_path: impl FnOnce() -> Option<Signature>,
    ) -> io::Result<Hashed> {
        let (observed, racy, torn) = self.check(file, size, at_path)?;
        Ok(Hashed {
            id,
            observed,
            racy,
            torn,
        })
    }

    pub(crate) fn check(
        self,
        file: &File,
        size: u64,
        at_path: impl FnOnce() -> Option<Signature>,
    ) -> io::Result<(Observed, bool, bool)> {
        let after = Observed::of(&file.metadata()?).signature;
        Ok(self.compare(size, &after, at_path().as_ref()))
    }

    pub(crate) fn compare(
        self,
        size: u64,
        after: &Signature,
        at_path: Option<&Signature>,
    ) -> (Observed, bool, bool) {
        (
            self.observed,
            self.observed.is_racy(self.clock),
            is_torn(&self.observed.signature, size, after, at_path),
        )
    }

    #[cfg(test)]
    pub(crate) fn same_tick(&mut self, after: &mut Signature, named: &mut Option<Signature>) {
        let tick = self
            .clock
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let tick = i64::try_from(tick.as_nanos()).unwrap_or(i64::MAX);
        let set = |signature: &mut Signature| {
            signature.mtime_ns = tick;
            signature.ctime_ns = tick;
        };
        set(&mut self.observed.signature);
        set(after);
        if let Some(named) = named {
            set(named);
        }
    }
}

/// Whether a file `seen` before a read of `read` bytes changed while it was
/// read: by its descriptor `after` the read, or by what its path names then
/// (`at_path`, `None` when nothing). Writes in one filesystem clock tick
/// can have identical signatures, so this check needs the separate racy test.
fn is_torn(seen: &Signature, read: u64, after: &Signature, at_path: Option<&Signature>) -> bool {
    let matches = |now: &Signature| {
        now.size == seen.size
            && now.mtime_ns == seen.mtime_ns
            && now.ctime_ns == seen.ctime_ns
            && now.dev == seen.dev
            && now.ino == seen.ino
    };
    read != seen.size || !matches(after) || !at_path.is_some_and(matches)
}

/// Keyed BLAKE3 content identifier of an in-memory buffer (same keying as
/// [`blake3_keyed`]). Lets callers verify re-read bytes against a scanned id
/// without another disk read.
#[must_use]
pub fn blake3_keyed_bytes(bytes: &[u8], key: &[u8; 32]) -> ContentId {
    hash_read(bytes, key).map_or(ContentId::Empty, |(id, _)| id)
}

/// What tells the copies of a sealed blob from anything else: the length of the
/// blob and the plain BLAKE3 of its bytes. The catalog records it with the key
/// the blob was sealed under. It is a hash of ciphertext, so it says nothing
/// about the content, and checking a copy against it needs no secret.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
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

/// Takes the digest of a blob that is written to it a part at a time.
#[derive(Default)]
pub struct BlobDigester {
    hasher: blake3::Hasher,
    len: u64,
}

impl BlobDigester {
    /// The digest of what was written so far.
    #[must_use]
    pub fn digest(&self) -> BlobDigest {
        BlobDigest {
            len: self.len,
            hash: *self.hasher.finalize().as_bytes(),
        }
    }
}

impl std::io::Write for BlobDigester {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(bytes);
        self.len = self.len.saturating_add(length(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The length of a buffer as a store gives the size of an object.
fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// What is not a regular file when it is opened (a link put in its place, a
/// pipe) is not read: it is an error.
fn hash_file(file_path: &Path, hasher: &mut blake3::Hasher) -> Result<blake3::Hash> {
    let Some(mut file) = open_plain(file_path)? else {
        return Err(anyhow!("not a regular file any more"));
    };
    hash_from(&mut file, hasher)?;
    Ok(hasher.finalize())
}

pub(crate) fn hash_read(mut file: impl Read, key: &[u8; 32]) -> io::Result<(ContentId, u64)> {
    let gear = gear_table(key);
    let mut cutter = FastCdc::new(&gear);
    let Some((first, many)) = cutter.first_chunk(&mut file)? else {
        return Ok((ContentId::Empty, 0));
    };
    let mut len = length(first);
    if !many {
        return Ok((ContentId::One(ChunkHash::of(first, key)), len));
    }
    let mut hasher = ContentHash::hasher(key);
    hasher.update(first);
    while let Some(chunk) = cutter.next_chunk(&mut file)? {
        hasher.update(chunk);
        len = len.saturating_add(length(chunk));
    }
    Ok((ContentId::from_bytes(*hasher.finalize().as_bytes()), len))
}

/// Feed what `file` has left to `hasher`; the number of bytes read.
fn hash_from(file: &mut impl Read, hasher: &mut blake3::Hasher) -> io::Result<u64> {
    let mut buf = Zeroizing::new(vec![0_u8; 65_536]);
    let mut read = 0_u64;
    loop {
        let size = match file.read(&mut buf) {
            Ok(size) => size,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if size == 0 {
            break;
        }
        let chunk = buf
            .get(..size)
            .ok_or_else(|| io::Error::other("Invalid read buffer size"))?;
        hasher.update(chunk);
        read = read.saturating_add(length(chunk));
    }
    Ok(read)
}

/// Open the regular file `name` of the open `directory` to read it, as
/// [`open_plain`] opens one at a path.
pub(crate) fn open_plain_at(directory: BorrowedFd<'_>, name: &OsStr) -> io::Result<Option<File>> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match openat(directory, name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(err) => {
            return match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
                    Ok(None)
                }
                _ => Err(err.into()),
            };
        }
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }

    Ok(Some(file))
}

/// Open the regular file at `path` to read it: `None` when what is there is
/// something else (a link, a directory, a pipe).
pub(crate) fn open_plain(path: &Path) -> io::Result<Option<File>> {
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        // How a link is refused differs from one system to the next: what is
        // there says whether that was it.
        Err(err) => {
            return match std::fs::symlink_metadata(path) {
                Ok(metadata) if !metadata.is_file() => Ok(None),
                _ => Err(err),
            };
        }
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }

    Ok(Some(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the scan finds in the place of a file it listed (a link, a pipe
    /// that nobody writes to) is not read, and is an error at once.
    #[test]
    fn only_a_regular_file_is_hashed() -> Result<()> {
        use std::{process::Command, sync::mpsc, time::Duration};

        let dir = tempfile::tempdir()?;
        let file = dir.path().join("file");
        std::fs::write(&file, b"content")?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link)?;
        let pipe = dir.path().join("pipe");
        assert!(Command::new("mkfifo").arg(&pipe).status()?.success());
        let key = [1_u8; 32];
        assert_eq!(
            blake3_keyed(&file, &key)?,
            blake3_keyed_bytes(b"content", &key)
        );

        for path in [link, pipe, dir.path().to_path_buf()] {
            let (sender, receiver) = mpsc::channel();
            let hashing = path.clone();
            std::thread::spawn(move || {
                let _ = sender.send(blake3_keyed(&hashing, &key).is_err());
            });
            let refused = receiver.recv_timeout(Duration::from_secs(10)).ok();
            assert_eq!(refused, Some(true), "{}", path.display());
        }

        Ok(())
    }

    /// A content id is spelled as it was when the catalog kept it as text:
    /// the name of its blob at a destination and the associated data of its
    /// wrapped key are the same bytes as before.
    #[test]
    fn a_file_that_moved_while_it_was_read_is_torn() {
        let seen = Signature {
            size: 4,
            mtime_ns: 1,
            ctime_ns: 2,
            ino: 3,
            dev: 4,
            nlink: 1,
        };
        assert!(!is_torn(&seen, 4, &seen, Some(&seen)));
        // Read short or long, grown, written to.
        assert!(is_torn(&seen, 3, &seen, Some(&seen)));
        assert!(is_torn(
            &seen,
            4,
            &Signature { size: 5, ..seen },
            Some(&seen)
        ));
        assert!(is_torn(
            &seen,
            4,
            &Signature {
                ctime_ns: 9,
                ..seen
            },
            Some(&seen)
        ));
        // The path names another file by the end, or none.
        assert!(is_torn(
            &seen,
            4,
            &seen,
            Some(&Signature { ino: 9, ..seen })
        ));
        assert!(is_torn(
            &seen,
            4,
            &seen,
            Some(&Signature { dev: 9, ..seen })
        ));
        assert!(is_torn(&seen, 4, &seen, None));
    }

    #[test]
    fn a_content_id_is_spelled_as_the_hex_it_was() {
        let key = [3_u8; 32];
        let id = blake3_keyed_bytes(b"content", &key);
        let hex = blake3::keyed_hash(&key, b"content").to_hex().to_string();

        assert_eq!(
            id.digest(),
            Some(blake3::keyed_hash(&key, b"content").as_bytes())
        );
        assert_eq!(id.to_hex(), hex);
        assert_eq!(id.to_string(), hex);
    }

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

        // In parts, it is the digest of the whole.
        let mut digester = BlobDigester::default();
        assert_eq!(digester.digest(), BlobDigest::of(b""));
        for part in blob.chunks(5) {
            std::io::Write::write_all(&mut digester, part).unwrap_or_default();
        }
        assert_eq!(digester.digest(), digest);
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
        assert_ne!(id_a.to_hex(), plain);

        Ok(())
    }
}
