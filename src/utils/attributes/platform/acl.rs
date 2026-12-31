//! The ACLs of FreeBSD and macOS, which are not extended attributes.

use super::super::{acl_items, encoding};
use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::NonNull,
};

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_free(acl: *mut c_void) -> c_int;
    #[cfg(target_os = "freebsd")]
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    #[cfg(target_os = "freebsd")]
    fn acl_is_trivial_np(acl: *mut c_void, trivial: *mut c_int) -> c_int;
    #[cfg(target_os = "macos")]
    fn acl_size(acl: *mut c_void) -> isize;
    #[cfg(target_os = "macos")]
    fn acl_copy_ext(buf: *mut c_void, acl: *mut c_void, size: isize) -> isize;
}

/// `struct acl` of `sys/acl.h`, with which the memory behind `acl_t` begins.
#[cfg(target_os = "freebsd")]
#[repr(C)]
struct Native {
    max: u32,
    count: u32,
    spare: [c_int; 4],
    entries: [acl_items::FreebsdEntry; acl_items::FREEBSD_ENTRIES],
}

/// The type of the item and its stored value, which is missing when the
/// stored form has no place for something in the ACL.
pub(in super::super) type Found = Option<(u8, Option<Vec<u8>>)>;

struct Acl(NonNull<c_void>);

impl Acl {
    fn read(fd: BorrowedFd<'_>, kind: c_int) -> io::Result<Option<Self>> {
        // SAFETY: the borrowed fd stays live and the caller supplies a native ACL kind.
        let acl = unsafe { acl_get_fd_np(fd.as_raw_fd(), kind) };
        if let Some(acl) = NonNull::new(acl) {
            return Ok(Some(Self(acl)));
        }
        let err = io::Error::last_os_error();
        if absent(err.raw_os_error()) {
            Ok(None)
        } else {
            Err(err)
        }
    }

    #[cfg(target_os = "freebsd")]
    fn has_entry(&self) -> io::Result<bool> {
        let mut entry = std::ptr::null_mut();
        // SAFETY: the ACL is live and entry is a writable pointer slot.
        let result = unsafe { acl_get_entry(self.0.as_ptr(), 0, &raw mut entry) };
        match result {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    #[cfg(target_os = "freebsd")]
    fn stored(&self, kind: u8) -> Option<Vec<u8>> {
        // SAFETY: the system allocated a whole acl_t_struct for this handle,
        // which begins with these fields, and self keeps it alive.
        let native = unsafe { self.0.cast::<Native>().as_ref() };
        let entries = native.entries.get(..usize::try_from(native.count).ok()?)?;
        if kind == encoding::NFS4_ACL {
            acl_items::nfs4_from_freebsd(entries)
        } else {
            acl_items::posix_from_freebsd(entries)
        }
    }

    #[cfg(target_os = "macos")]
    fn stored(&self) -> io::Result<Option<Vec<u8>>> {
        // SAFETY: the ACL is live.
        let size = unsafe { acl_size(self.0.as_ptr()) };
        let size = usize::try_from(size).map_err(|_| io::Error::last_os_error())?;
        // The call writes 32-bit numbers.
        let mut external = vec![0_u32; size.div_ceil(4)];
        // SAFETY: the ACL is live and the call writes at most size bytes, which
        // the buffer has and which it borrows only for the call.
        let written = unsafe {
            acl_copy_ext(
                external.as_mut_ptr().cast(),
                self.0.as_ptr(),
                size.cast_signed(),
            )
        };
        let written = usize::try_from(written).map_err(|_| io::Error::last_os_error())?;
        let mut external: Vec<u8> = external.into_iter().flat_map(u32::to_ne_bytes).collect();
        external.truncate(written);
        Ok(acl_items::macos_from_external(&external))
    }

    #[cfg(target_os = "freebsd")]
    fn nontrivial(&self) -> io::Result<bool> {
        let mut trivial = 0;
        // SAFETY: ACL is live and trivial is a writable native integer.
        let result = unsafe { acl_is_trivial_np(self.0.as_ptr(), &raw mut trivial) };
        if result == 0 {
            Ok(trivial == 0)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

const fn absent(errno: Option<c_int>) -> bool {
    matches!(errno, Some(libc::ENOENT | libc::ENOATTR))
}

#[cfg(all(test, target_os = "macos"))]
const _: () = {
    assert!(!absent(Some(libc::EOPNOTSUPP)));
    assert!(!absent(Some(libc::ENOTSUP)));
    assert!(!absent(Some(libc::EACCES)));
};

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this owns the one pointer returned by a successful read.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

#[cfg(target_os = "macos")]
pub(in super::super) fn acls(
    fd: BorrowedFd<'_>,
    _directory: bool,
) -> (io::Result<Found>, io::Result<Found>) {
    const EXTENDED: c_int = 0x100;
    let access = Acl::read(fd, EXTENDED).and_then(|acl| match acl {
        // No entry and no flag: it says nothing.
        Some(acl) => Ok(match acl.stored()? {
            Some(value) if value.iter().all(|&byte| byte == 0) => None,
            stored => Some((encoding::MACOS_ACL, stored)),
        }),
        None => Ok(None),
    });
    (access, Ok(None))
}

#[cfg(target_os = "freebsd")]
pub(in super::super) fn acls(
    fd: BorrowedFd<'_>,
    directory: bool,
) -> (io::Result<Found>, io::Result<Found>) {
    const ACCESS: c_int = 2;
    const DEFAULT: c_int = 3;
    const NFS4: c_int = 4;
    let access = |native, kind| {
        Acl::read(fd, native).and_then(|acl| match acl {
            Some(acl) if acl.nontrivial()? => Ok(Some((kind, acl.stored(kind)))),
            _ => Ok(None),
        })
    };
    let unable = |err: io::Error| {
        let default = if directory {
            Err(io::Error::from_raw_os_error(
                err.raw_os_error().unwrap_or(libc::EIO),
            ))
        } else {
            Ok(None)
        };
        (Err(err), default)
    };
    match has_kind(fd, libc::_PC_ACL_NFS4) {
        Ok(true) => return (access(NFS4, encoding::NFS4_ACL), Ok(None)),
        Ok(false) => (),
        Err(err) => return unable(err),
    }
    match has_kind(fd, libc::_PC_ACL_EXTENDED) {
        Ok(true) => (),
        Ok(false) => return unable(io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
        Err(err) => return unable(err),
    }
    let default = if directory {
        Acl::read(fd, DEFAULT).and_then(|acl| match acl {
            Some(acl) if acl.has_entry()? => Ok(Some((
                encoding::POSIX_DEFAULT,
                acl.stored(encoding::POSIX_DEFAULT),
            ))),
            _ => Ok(None),
        })
    } else {
        Ok(None)
    };
    (access(ACCESS, encoding::POSIX_ACCESS), default)
}

#[cfg(target_os = "freebsd")]
fn has_kind(fd: BorrowedFd<'_>, kind: c_int) -> io::Result<bool> {
    // SAFETY: the fd stays live, the option is a native constant, and errno
    // belongs to this thread. Clear it to distinguish -1 without an error.
    let supported = unsafe {
        *libc::__error() = 0;
        libc::fpathconf(fd.as_raw_fd(), kind)
    };
    if supported >= 0 {
        return Ok(supported != 0);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(0 | libc::EINVAL | libc::EOPNOTSUPP) => Ok(false),
        _ => Err(err),
    }
}
