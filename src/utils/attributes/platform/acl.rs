//! BSD ACLs are not xattrs in the user namespace. Detect, never copy them.

use std::{
    ffi::{c_int, c_void},
    io,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::{self, NonNull},
};

unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_free(acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    #[cfg(target_os = "freebsd")]
    fn acl_is_trivial_np(acl: *mut c_void, trivial: *mut c_int) -> c_int;
}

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

    fn has_entry(&self) -> io::Result<bool> {
        let mut entry = ptr::null_mut();
        // SAFETY: the ACL is live and entry is a writable pointer slot.
        let result = unsafe { acl_get_entry(self.0.as_ptr(), 0, &raw mut entry) };
        #[cfg(target_os = "macos")]
        match result {
            0 => Ok(true),
            _ if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
        #[cfg(target_os = "freebsd")]
        match result {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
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
    match errno {
        Some(libc::ENOENT | libc::ENOATTR | libc::EOPNOTSUPP | libc::ENOSYS) => true,
        #[cfg(target_os = "macos")]
        Some(libc::ENOTSUP) => true,
        _ => false,
    }
}

#[cfg(all(test, target_os = "macos"))]
const _: () = {
    assert!(absent(Some(libc::EOPNOTSUPP)));
    assert!(absent(Some(libc::ENOTSUP)));
    assert!(!absent(Some(libc::EACCES)));
};

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this owns the one pointer returned by a successful read.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

#[cfg(target_os = "macos")]
pub(super) fn excluded(
    fd: BorrowedFd<'_>,
    _directory: bool,
) -> (io::Result<bool>, io::Result<bool>) {
    const EXTENDED: c_int = 0x100;
    let access =
        Acl::read(fd, EXTENDED).and_then(|acl| acl.as_ref().map_or(Ok(false), Acl::has_entry));
    (access, Ok(false))
}

#[cfg(target_os = "freebsd")]
pub(super) fn excluded(
    fd: BorrowedFd<'_>,
    directory: bool,
) -> (io::Result<bool>, io::Result<bool>) {
    const ACCESS: c_int = 2;
    const DEFAULT: c_int = 3;
    const NFS4: c_int = 4;
    let access =
        |kind| Acl::read(fd, kind).and_then(|acl| acl.as_ref().map_or(Ok(false), Acl::nontrivial));
    let unable = |err: io::Error| {
        let default = if directory {
            Err(io::Error::from_raw_os_error(
                err.raw_os_error().unwrap_or(libc::EIO),
            ))
        } else {
            Ok(false)
        };
        (Err(err), default)
    };
    match has_kind(fd, libc::_PC_ACL_NFS4) {
        Ok(true) => match access(NFS4) {
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => (),
            result => return (result, Ok(false)),
        },
        Ok(false) => (),
        Err(err) => return unable(err),
    }
    match has_kind(fd, libc::_PC_ACL_EXTENDED) {
        Ok(true) => (),
        Ok(false) => return (Ok(false), Ok(false)),
        Err(err) => return unable(err),
    }
    let default = if directory {
        Acl::read(fd, DEFAULT).and_then(|acl| acl.as_ref().map_or(Ok(false), Acl::has_entry))
    } else {
        Ok(false)
    };
    let absent_if_wrong_kind = |result: io::Result<bool>| match result {
        Err(err) if err.raw_os_error() == Some(libc::EINVAL) => Ok(false),
        result => result,
    };
    (
        absent_if_wrong_kind(access(ACCESS)),
        absent_if_wrong_kind(default),
    )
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
