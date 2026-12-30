//! Scratch ranges for indirect values and positional I/O for resource forks.

use crate::utils::hash::BlobDigest;
use std::{
    fs::File,
    io::{self, Read},
    os::{fd::BorrowedFd, unix::fs::FileExt},
    sync::Arc,
};

pub(crate) const NAME: &[u8] = b"com.apple.ResourceFork";
pub(crate) const BLOCK: usize = 128 * 1024;

#[derive(Clone)]
pub(crate) struct Staged {
    file: Arc<File>,
    offset: u64,
    pub(crate) size: u64,
}

impl PartialEq for Staged {
    fn eq(&self, other: &Self) -> bool {
        self.size == other.size
            && ((Arc::ptr_eq(&self.file, &other.file) && self.offset == other.offset)
                || same(self.reader(), other.reader(), self.size).unwrap_or(false))
    }
}

impl Eq for Staged {}

pub(super) struct Capture<'a> {
    open: &'a dyn Fn() -> io::Result<File>,
    file: Option<Arc<File>>,
    end: u64,
}

impl<'a> Capture<'a> {
    pub(super) fn new(open: &'a dyn Fn() -> io::Result<File>) -> Self {
        Self {
            open,
            file: None,
            end: 0,
        }
    }

    pub(super) fn store(&mut self, read: impl Read, size: u64) -> io::Result<Staged> {
        let end = self
            .end
            .checked_add(size)
            .ok_or(io::ErrorKind::InvalidData)?;
        if self.file.is_none() {
            self.file = Some(Arc::new((self.open)()?));
        }
        let file = self.file.as_ref().ok_or(io::ErrorKind::NotFound)?;
        read_value(read, size, |bytes, at| {
            file.write_all_at(bytes, self.end + at)
        })?;
        let staged = Staged {
            file: file.clone(),
            offset: self.end,
            size,
        };
        self.end = end;
        Ok(staged)
    }
}

/// Verify a preview read with one fixed buffer and enough evidence to
/// compare the value if the stability bracket needs a second observation.
pub(super) fn preview(read: impl Read, size: u64) -> io::Result<BlobDigest> {
    let mut digest = blake3::Hasher::new();
    read_value(read, size, |bytes, _| {
        digest.update(bytes);
        Ok(())
    })?;
    Ok(BlobDigest {
        len: size,
        hash: *digest.finalize().as_bytes(),
    })
}

fn read_value(
    mut read: impl Read,
    size: u64,
    mut consume: impl FnMut(&[u8], u64) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = zeroize::Zeroizing::new(vec![0; BLOCK]);
    let mut at = 0;
    while at < size {
        let bytes = prefix(&mut buffer, size - at);
        read.read_exact(bytes)?;
        consume(bytes, at)?;
        at += bytes.len() as u64;
    }
    if read.read(&mut [0])? != 0 {
        return Err(io::Error::from_raw_os_error(libc::EAGAIN));
    }
    Ok(())
}

impl Staged {
    #[cfg(test)]
    pub(crate) fn capture(file: File, read: impl Read, size: u64) -> io::Result<Self> {
        Capture {
            open: &|| Err(io::ErrorKind::Unsupported.into()),
            file: Some(Arc::new(file)),
            end: 0,
        }
        .store(read, size)
    }

    #[cfg(test)]
    pub(crate) fn is_shared(&self) -> bool {
        Arc::strong_count(&self.file) > 1
    }

    pub(crate) fn reader(&self) -> At<'_> {
        At {
            file: &self.file,
            offset: self.offset,
            remaining: self.size,
        }
    }
}

pub(crate) struct At<'a> {
    pub(crate) file: &'a File,
    pub(crate) offset: u64,
    pub(crate) remaining: u64,
}

impl Read for At<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let got = self
            .file
            .read_at(prefix(bytes, self.remaining), self.offset)?;
        self.offset += got as u64;
        self.remaining -= got as u64;
        Ok(got)
    }
}

pub(crate) fn native(name: &[u8]) -> bool {
    // Resource forks are the only macOS xattr with positional calls.
    cfg!(target_os = "macos") && name == NAME
}

pub(super) fn prefix(bytes: &mut [u8], remaining: u64) -> &mut [u8] {
    let n = usize::try_from(remaining)
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    bytes.split_at_mut(n).0
}

pub(super) fn same(
    mut actual: impl Read,
    mut expected: impl Read,
    mut remaining: u64,
) -> io::Result<bool> {
    let mut actual_buf = zeroize::Zeroizing::new(vec![0; BLOCK]);
    let mut expected_buf = zeroize::Zeroizing::new(vec![0; BLOCK]);
    while remaining != 0 {
        let left = prefix(&mut actual_buf, remaining);
        let right = prefix(&mut expected_buf, remaining);
        if actual.read_exact(left).is_err() {
            return Ok(false);
        }
        expected.read_exact(right)?;
        if left != right {
            return Ok(false);
        }
        remaining -= left.len() as u64;
    }
    Ok(true)
}

pub(super) fn reader(fd: BorrowedFd<'_>, size: u64) -> impl Read + '_ {
    NativeReader {
        fd,
        size,
        position: 0,
    }
}

struct NativeReader<'a> {
    fd: BorrowedFd<'a>,
    size: u64,
    position: u64,
}

impl Read for NativeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.position == self.size || buf.is_empty() {
            return Ok(0);
        }
        let buf = prefix(buf, (self.size - self.position).min(BLOCK as u64));
        let n = read_at(self.fd, buf, self.position)?;
        if n > buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.position += n as u64;
        Ok(n)
    }
}

#[cfg(target_os = "macos")]
fn read_at(fd: BorrowedFd<'_>, buf: &mut [u8], position: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let position = u32::try_from(position).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the descriptor, static C name and writable buffer live through the call.
    let got = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            c"com.apple.ResourceFork".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            position,
            0,
        )
    };
    usize::try_from(got).map_err(|_| io::Error::last_os_error())
}

#[cfg(not(target_os = "macos"))]
fn read_at(_: BorrowedFd<'_>, _: &mut [u8], _: u64) -> io::Result<usize> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "macos")]
pub(super) fn write_at(fd: BorrowedFd<'_>, bytes: &[u8], position: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let position = u32::try_from(position).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the descriptor, static C name and input slice live through the call.
    let result = unsafe {
        libc::fsetxattr(
            fd.as_raw_fd(),
            c"com.apple.ResourceFork".as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            position,
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) fn write_at(_: BorrowedFd<'_>, _: &[u8], _: u64) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
#[test]
fn capture_and_compare_a_large_fork_in_bounded_blocks() -> anyhow::Result<()> {
    struct Source(io::Take<io::Repeat>);
    impl Read for Source {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if bytes.len() > BLOCK {
                return Err(io::Error::other("read exceeds one block"));
            }
            self.0.read(bytes)
        }
    }

    let size = 9 * 1024 * 1024 + 1;
    let capture = |byte| -> io::Result<Staged> {
        Staged::capture(
            tempfile::tempfile()?,
            Source(io::repeat(byte).take(size)),
            size,
        )
    };
    let original = capture(7)?;
    assert!(original == capture(7)?);
    assert!(original != capture(8)?);
    assert!(same(original.reader(), io::repeat(7), size)?);
    Ok(())
}
