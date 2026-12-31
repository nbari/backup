//! Descriptor-only extended attribute calls. No name is resolved as a path.

use std::{io, os::fd::BorrowedFd};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod acl;
pub(super) mod posix_acl;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(super) use acl::{Found, access_acl, acls};
#[cfg(target_os = "macos")]
pub(super) use acl::{give_macos, may_change_children, take_macos};
#[cfg(target_os = "freebsd")]
pub(super) use acl::{give_nfs4, supports_nfs4, take_nfs4};

pub(super) fn no_data(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    const NO_DATA: i32 = libc::ENODATA;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    const NO_DATA: i32 = libc::ENOATTR;
    err.raw_os_error() == Some(NO_DATA)
}

pub(super) fn unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported || err.raw_os_error() == Some(libc::ENOSYS)
}

#[cfg(target_os = "linux")]
pub(super) const SYSTEM: u8 = super::policy::LINUX;
#[cfg(target_os = "macos")]
pub(super) const SYSTEM: u8 = super::policy::MACOS;
#[cfg(target_os = "freebsd")]
pub(super) const SYSTEM: u8 = super::policy::FREEBSD;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn list(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    Ok(rustix::fs::flistxattr(fd, buf)?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn get(fd: BorrowedFd<'_>, name: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    Ok(if buf.is_empty() {
        rustix::fs::fgetxattr_query(fd, name)?
    } else {
        rustix::fs::fgetxattr(fd, name, buf)?
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn set(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    Ok(rustix::fs::fsetxattr(
        fd,
        name,
        value,
        rustix::fs::XattrFlags::empty(),
    )?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    Ok(rustix::fs::fremovexattr(fd, name)?)
}

#[cfg(target_os = "freebsd")]
use std::{ffi::CString, os::fd::AsRawFd, ptr};

#[cfg(target_os = "freebsd")]
pub(super) fn set(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: the borrowed descriptor, terminated name and initialized
    // input slice live through the call; the kernel reads at most its length.
    let written = unsafe {
        libc::extattr_set_fd(
            fd.as_raw_fd(),
            libc::EXTATTR_NAMESPACE_USER,
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
        )
    };
    match usize::try_from(written) {
        Ok(n) if n == value.len() => Ok(()),
        Ok(_) => Err(io::ErrorKind::WriteZero.into()),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

#[cfg(target_os = "freebsd")]
pub(super) fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: the borrowed descriptor and NUL-terminated name stay live
    // through the synchronous call; it does not take ownership of either.
    let result = unsafe {
        libc::extattr_delete_fd(fd.as_raw_fd(), libc::EXTATTR_NAMESPACE_USER, name.as_ptr())
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "freebsd")]
fn list(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: a borrowed descriptor and null output with length zero ask
    // for the length without writing to userspace.
    let size = unsafe {
        libc::extattr_list_fd(
            fd.as_raw_fd(),
            libc::EXTATTR_NAMESPACE_USER,
            ptr::null_mut(),
            0,
        )
    };
    let size = filled(size, buf.len())?;
    if size == 0 {
        return Ok(0);
    }
    // SAFETY: the borrowed descriptor stays open; the kernel writes at most
    // buf.len() bytes to the initialized, exclusively borrowed slice.
    let got = unsafe {
        libc::extattr_list_fd(
            fd.as_raw_fd(),
            libc::EXTATTR_NAMESPACE_USER,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let got = filled(got, buf.len())?;
    if size != got {
        return Err(io::Error::from_raw_os_error(libc::EAGAIN));
    }
    Ok(got)
}

#[cfg(target_os = "freebsd")]
pub(super) fn get(fd: BorrowedFd<'_>, name: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    let name = CString::new(name)?;
    // SAFETY: the descriptor and terminated name live through both calls;
    // a null output with length zero requests only the size.
    let size = unsafe {
        libc::extattr_get_fd(
            fd.as_raw_fd(),
            libc::EXTATTR_NAMESPACE_USER,
            name.as_ptr(),
            ptr::null_mut(),
            0,
        )
    };
    if buf.is_empty() {
        return usize::try_from(size).map_err(|_| io::Error::last_os_error());
    }
    let size = filled(size, buf.len())?;
    // SAFETY: the same inputs remain live; the initialized output slice
    // remains exclusively borrowed and its full length is passed.
    let got = unsafe {
        libc::extattr_get_fd(
            fd.as_raw_fd(),
            libc::EXTATTR_NAMESPACE_USER,
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let got = filled(got, buf.len())?;
    if size != got {
        return Err(io::Error::from_raw_os_error(libc::EAGAIN));
    }
    Ok(got)
}

#[cfg(target_os = "freebsd")]
fn filled(got: isize, capacity: usize) -> io::Result<usize> {
    let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
    if got >= capacity {
        return Err(io::Error::from_raw_os_error(libc::ERANGE));
    }
    Ok(got)
}

pub(super) fn with_names<T>(
    fd: BorrowedFd<'_>,
    use_names: impl FnOnce(Vec<&[u8]>) -> T,
) -> io::Result<T> {
    use super::encoding::NAME_LIST;
    let decode = |buf: &[u8], n| {
        buf.get(..n)
            .and_then(names)
            .map(use_names)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    };
    let mut small = [0; 512];
    match list(fd, &mut small) {
        Ok(n) => return decode(&small, n),
        Err(err) if err.raw_os_error() == Some(libc::ERANGE) => (),
        Err(err) => return Err(err),
    }
    let mut buf = vec![0; 4096];
    loop {
        match list(fd, &mut buf) {
            Ok(n) => return decode(&buf, n),
            Err(err) if err.raw_os_error() == Some(libc::ERANGE) && buf.len() <= NAME_LIST => {
                buf.resize((buf.len() * 2).min(NAME_LIST + 1), 0);
            }
            Err(err) => return Err(err),
        }
    }
}

fn names(mut buf: &[u8]) -> Option<Vec<&[u8]>> {
    let mut names = Vec::new();
    while !buf.is_empty() {
        let (name, rest) = if SYSTEM == super::policy::FREEBSD {
            let (&len, rest) = buf.split_first()?;
            rest.split_at_checked(usize::from(len))?
        } else {
            let end = buf.iter().position(|byte| *byte == 0)?;
            (buf.get(..end)?, buf.get(end + 1..)?)
        };
        names.push(name);
        buf = rest;
    }
    names.sort_unstable();
    if names
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left == right))
    {
        return None;
    }
    Some(names)
}
