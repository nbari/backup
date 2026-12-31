//! The POSIX ACLs of an entry in their stored form: extended attributes on
//! Linux, calls of their own on FreeBSD. macOS has none.

#[cfg(not(target_os = "freebsd"))]
use std::{io, os::fd::BorrowedFd};

/// The two places an entry has for an ACL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Slot {
    Access,
    Default,
}

#[cfg(target_os = "linux")]
pub(in super::super) use linux::{read, remove, set};

#[cfg(target_os = "linux")]
mod linux {
    use super::{BorrowedFd, Slot, io};
    use crate::utils::attributes::{
        platform::{self, no_data},
        posix::{ACCESS, DEFAULT},
    };

    const fn name(slot: Slot) -> &'static [u8] {
        match slot {
            Slot::Access => ACCESS,
            Slot::Default => DEFAULT,
        }
    }

    /// The ACL in this place, or nothing if the mode says it all.
    pub(in super::super::super) fn read(
        fd: BorrowedFd<'_>,
        slot: Slot,
    ) -> io::Result<Option<Vec<u8>>> {
        let read = || {
            let mut value = vec![0; platform::get(fd, name(slot), &mut [])?];
            let size = platform::get(fd, name(slot), &mut value)?;
            value.truncate(size);
            Ok(value)
        };
        match read() {
            Ok(value) => Ok(Some(value)),
            Err(err) if no_data(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub(in super::super::super) fn set(
        fd: BorrowedFd<'_>,
        slot: Slot,
        value: &[u8],
    ) -> io::Result<()> {
        platform::set(fd, name(slot), value)
    }

    /// Take the ACL away. The mode stays as it is.
    pub(in super::super::super) fn remove(fd: BorrowedFd<'_>, slot: Slot) -> io::Result<()> {
        platform::remove(fd, name(slot))
    }
}

#[cfg(target_os = "freebsd")]
pub(in super::super) use super::acl::{
    posix_acl as read, remove_posix_acl as remove, set_posix_acl as set,
};

#[cfg(target_os = "macos")]
pub(in super::super) fn read(_: BorrowedFd<'_>, _: Slot) -> io::Result<Option<Vec<u8>>> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "macos")]
pub(in super::super) fn set(_: BorrowedFd<'_>, _: Slot, _: &[u8]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(target_os = "macos")]
pub(in super::super) fn remove(_: BorrowedFd<'_>, _: Slot) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
