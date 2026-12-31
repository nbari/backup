//! The ACLs of FreeBSD and macOS, which are not extended attributes.

use super::super::{acl_items, encoding};
#[cfg(target_os = "freebsd")]
use super::posix_acl::Slot;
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
    #[cfg(target_os = "freebsd")]
    fn acl_delete_fd_np(fd: c_int, kind: c_int) -> c_int;
    #[cfg(target_os = "freebsd")]
    fn __acl_set_fd(fd: c_int, kind: c_int, acl: *mut Native) -> c_int;
    #[cfg(target_os = "freebsd")]
    fn acl_strip_np(acl: *mut c_void, recalculate_mask: c_int) -> *mut c_void;
    fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_int) -> c_int;
    #[cfg(target_os = "macos")]
    fn acl_copy_int(buf: *const c_void) -> *mut c_void;
    #[cfg(target_os = "macos")]
    fn acl_init(count: c_int) -> *mut c_void;
    #[cfg(target_os = "macos")]
    fn acl_size(acl: *mut c_void) -> isize;
    #[cfg(target_os = "macos")]
    fn acl_copy_ext(buf: *mut c_void, acl: *mut c_void, size: isize) -> isize;
}

/// Ask the kernel, which knows whom an entry of the ACL names, in which order
/// the entries stand, and that root is not asked.
#[cfg(target_os = "macos")]
pub(in super::super) fn may_change_children(fd: BorrowedFd<'_>) -> bool {
    // `_WRITE_OK`, `_APPEND_OK` and `_RMFILE_OK` of sys/unistd.h: add a file,
    // add a directory, remove an entry. Each on its own, as the calls that
    // follow ask: together, a denial of one that an earlier entry allows
    // would still refuse all of them.
    [1 << 10, 1 << 13, 1 << 14].into_iter().all(|right| {
        // SAFETY: the descriptor and the terminated name live through the call.
        unsafe { libc::faccessat(fd.as_raw_fd(), c".".as_ptr(), right, libc::AT_EACCESS) == 0 }
    })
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

#[cfg(target_os = "freebsd")]
impl Native {
    fn of(entries: &[acl_items::FreebsdEntry]) -> Option<Self> {
        let mut native = Self {
            // The system takes no other number.
            max: u32::try_from(acl_items::FREEBSD_ENTRIES).ok()?,
            count: u32::try_from(entries.len()).ok()?,
            spare: [0; 4],
            entries: [acl_items::FreebsdEntry::default(); acl_items::FREEBSD_ENTRIES],
        };
        native
            .entries
            .get_mut(..entries.len())?
            .copy_from_slice(entries);
        Some(native)
    }

    fn give(mut self, fd: BorrowedFd<'_>, kind: c_int) -> io::Result<()> {
        // SAFETY: the borrowed fd stays live; the call reads one whole struct
        // acl, which this is, and keeps no pointer to it.
        if unsafe { __acl_set_fd(fd.as_raw_fd(), kind, &raw mut self) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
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

impl Acl {
    fn owned(acl: *mut c_void) -> io::Result<Self> {
        NonNull::new(acl)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }

    fn give(&self, fd: BorrowedFd<'_>, kind: c_int) -> io::Result<()> {
        // SAFETY: the borrowed fd and the ACL stay live through the call, which
        // takes ownership of neither.
        if unsafe { acl_set_fd_np(fd.as_raw_fd(), self.0.as_ptr(), kind) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// `ACL_TYPE_EXTENDED`.
#[cfg(target_os = "macos")]
const EXTENDED: c_int = 0x100;

/// Give the entry a stored macOS ACL.
#[cfg(target_os = "macos")]
pub(in super::super) fn give_macos(fd: BorrowedFd<'_>, value: &[u8]) -> io::Result<()> {
    let external = acl_items::macos_to_external(value)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    // The call reads 32-bit numbers.
    let external: Vec<u32> = external
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&word| u32::from_ne_bytes(word))
        .collect();
    // SAFETY: the buffer is a whole external ACL, whose count says how much of
    // it is read, and the call keeps no pointer to it.
    Acl::owned(unsafe { acl_copy_int(external.as_ptr().cast()) })?.give(fd, EXTENDED)
}

/// Take the ACL away: one without entries takes its place.
#[cfg(target_os = "macos")]
pub(in super::super) fn take_macos(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: the call takes a count and returns an ACL of its own.
    Acl::owned(unsafe { acl_init(1) })?.give(fd, EXTENDED)
}

/// `ACL_TYPE_NFS4`.
#[cfg(target_os = "freebsd")]
const NFS4: c_int = 4;

/// Give the entry a stored `NFSv4` ACL.
#[cfg(target_os = "freebsd")]
pub(in super::super) fn give_nfs4(fd: BorrowedFd<'_>, value: &[u8]) -> io::Result<()> {
    if !supports_nfs4(fd)? {
        return Err(io::ErrorKind::Unsupported.into());
    }
    acl_items::nfs4_to_freebsd(value)
        .and_then(|entries| Native::of(&entries))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
        .give(fd, NFS4)
}

/// Take the ACL away: the one that the mode says takes its place.
#[cfg(target_os = "freebsd")]
pub(in super::super) fn take_nfs4(fd: BorrowedFd<'_>) -> io::Result<()> {
    if !supports_nfs4(fd)? {
        return remove_posix_acl(fd, Slot::Access);
    }
    let Some(acl) = Acl::read(fd, NFS4)? else {
        return Ok(());
    };
    // SAFETY: the ACL is live, and the call returns one of its own.
    Acl::owned(unsafe { acl_strip_np(acl.0.as_ptr(), 0) })?.give(fd, NFS4)
}

const fn absent(errno: Option<c_int>) -> bool {
    matches!(errno, Some(libc::ENOENT | libc::ENOATTR))
}

#[cfg(target_os = "macos")]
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
    (access_acl(fd, true), Ok(None))
}

#[cfg(target_os = "macos")]
pub(in super::super) fn access_acl(fd: BorrowedFd<'_>, _include_posix: bool) -> io::Result<Found> {
    Acl::read(fd, EXTENDED).and_then(|acl| match acl {
        // No entry and no flag: it says nothing.
        Some(acl) => Ok(match acl.stored()? {
            Some(value) if value.iter().all(|&byte| byte == 0) => None,
            stored => Some((encoding::MACOS_ACL, stored)),
        }),
        None => Ok(None),
    })
}

#[cfg(target_os = "freebsd")]
const ACCESS: c_int = 2;
#[cfg(target_os = "freebsd")]
const DEFAULT: c_int = 3;

/// The type of the POSIX ACL in this place, or nothing if a file of this kind
/// has no such place. A volume without POSIX ACLs is an error.
#[cfg(target_os = "freebsd")]
fn posix_place(fd: BorrowedFd<'_>, slot: Slot) -> io::Result<Option<c_int>> {
    if supports_nfs4(fd)? || !has_kind(fd, libc::_PC_ACL_EXTENDED)? {
        return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    Ok(match slot {
        Slot::Access => Some(ACCESS),
        Slot::Default => {
            let mode = rustix::fs::fstat(fd)?.st_mode;
            rustix::fs::FileType::from_raw_mode(mode)
                .is_dir()
                .then_some(DEFAULT)
        }
    })
}

/// The POSIX ACL in this place, or nothing if the mode says it all.
#[cfg(target_os = "freebsd")]
pub(in super::super) fn posix_acl(fd: BorrowedFd<'_>, slot: Slot) -> io::Result<Option<Vec<u8>>> {
    let Some(kind) = posix_place(fd, slot)? else {
        return Ok(None);
    };
    let Some(acl) = Acl::read(fd, kind)? else {
        return Ok(None);
    };
    let says_more = match slot {
        Slot::Access => acl.nontrivial()?,
        Slot::Default => acl.has_entry()?,
    };
    if !says_more {
        return Ok(None);
    }
    acl.stored(encoding::POSIX_ACCESS)
        .map(Some)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(target_os = "freebsd")]
pub(in super::super) fn set_posix_acl(
    fd: BorrowedFd<'_>,
    slot: Slot,
    value: &[u8],
) -> io::Result<()> {
    let kind =
        posix_place(fd, slot)?.ok_or_else(|| io::Error::from_raw_os_error(libc::EOPNOTSUPP))?;
    let native = acl_items::posix_to_freebsd(value).and_then(|entries| Native::of(&entries));
    native
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
        .give(fd, kind)
}

/// Take the ACL away. The mode stays as it is: `acl_strip_np` would give the
/// owning group what the mask of the ACL had kept from it.
#[cfg(target_os = "freebsd")]
pub(in super::super) fn remove_posix_acl(fd: BorrowedFd<'_>, slot: Slot) -> io::Result<()> {
    let Some(kind) = posix_place(fd, slot)? else {
        return Ok(());
    };
    if slot == Slot::Default {
        // SAFETY: the borrowed fd stays live through the call.
        return if unsafe { acl_delete_fd_np(fd.as_raw_fd(), kind) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
    }
    let mode = u32::from(rustix::fs::fstat(fd)?.st_mode);
    let plain = acl_items::posix_of_mode(mode);
    Native::of(&plain)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
        .give(fd, kind)
}

#[cfg(target_os = "freebsd")]
pub(in super::super) fn acls(
    fd: BorrowedFd<'_>,
    directory: bool,
) -> (io::Result<Found>, io::Result<Found>) {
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
    let kind = match access_kind(fd) {
        Ok(kind) => kind,
        Err(err) => return unable(err),
    };
    if kind == NFS4 {
        return (read_access(fd, kind), Ok(None));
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
    (read_access(fd, kind), default)
}

#[cfg(target_os = "freebsd")]
pub(in super::super) fn access_acl(fd: BorrowedFd<'_>, include_posix: bool) -> io::Result<Found> {
    let kind = access_kind(fd)?;
    if kind == NFS4 || include_posix {
        read_access(fd, kind)
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "freebsd")]
fn access_kind(fd: BorrowedFd<'_>) -> io::Result<c_int> {
    if supports_nfs4(fd)? {
        Ok(NFS4)
    } else if has_kind(fd, libc::_PC_ACL_EXTENDED)? {
        Ok(ACCESS)
    } else {
        // With its number: `acls` says the same of the default ACL by it.
        Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
    }
}

#[cfg(target_os = "freebsd")]
fn read_access(fd: BorrowedFd<'_>, native: c_int) -> io::Result<Found> {
    let kind = if native == NFS4 {
        encoding::NFS4_ACL
    } else {
        encoding::POSIX_ACCESS
    };
    match Acl::read(fd, native)? {
        Some(acl) if acl.nontrivial()? => Ok(Some((kind, acl.stored(kind)))),
        _ => Ok(None),
    }
}

#[cfg(target_os = "freebsd")]
pub(in super::super) fn supports_nfs4(fd: BorrowedFd<'_>) -> io::Result<bool> {
    has_kind(fd, libc::_PC_ACL_NFS4)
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
