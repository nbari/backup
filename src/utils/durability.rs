//! Flush file data and directory entries to durable storage.

use rustix::{fd::AsFd, io::Errno};

pub(crate) fn unsupported(err: Errno) -> bool {
    err == Errno::INVAL || err == Errno::NOTSUP || err == Errno::OPNOTSUPP
}

/// On macOS, ask the device to flush its write cache as well. Filesystems
/// without a full flush still get the ordinary sync.
pub(crate) fn sync(fd: impl AsFd) -> rustix::io::Result<()> {
    #[cfg(target_os = "macos")]
    match rustix::io::retry_on_intr(|| rustix::fs::fcntl_fullfsync(fd.as_fd())) {
        Ok(()) => return Ok(()),
        Err(err) if unsupported(err) || err == Errno::NOTTY => {}
        Err(err) => return Err(err),
    }
    rustix::io::retry_on_intr(|| rustix::fs::fsync(fd.as_fd()))
}

pub(crate) fn sync_directory(fd: impl AsFd) -> rustix::io::Result<()> {
    match sync(fd) {
        Err(err) if unsupported(err) => Ok(()),
        result => result,
    }
}
