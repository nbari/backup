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

/// Linux can return a namespace-bound file capability in its portable
/// form when the caller or mount maps the owning namespace to UID 0.
pub(super) fn can_capture_capability(fd: BorrowedFd<'_>) -> bool {
    #[cfg(target_os = "linux")]
    return std::fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| map.split_whitespace().eq(["0", "0", "4294967295"]))
        && mount_idmapped(fd) == Some(false);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        false
    }
}

#[cfg(target_os = "linux")]
fn mount_idmapped(fd: BorrowedFd<'_>) -> Option<bool> {
    // statmount and STATX_MNT_ID_UNIQUE arrived in Linux 6.8. A filter can
    // also deny statmount. In mountinfo (Linux 2.6.26), idmapped is a per-mount
    // option since Linux 5.12, the first kernel with ID-mapped mounts.
    #[cfg(all(
        target_pointer_width = "64",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "powerpc64",
            target_arch = "s390x"
        )
    ))]
    if let Some(idmapped) = statmount_idmapped(fd) {
        return Some(idmapped);
    }

    let id = mount_id(fd)?;
    let mounts = std::fs::read("/proc/self/mountinfo").ok()?;
    mountinfo_idmapped(&mounts, id)
}

#[cfg(target_os = "linux")]
fn mount_id(fd: BorrowedFd<'_>) -> Option<u64> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    use std::os::fd::AsRawFd;

    // STATX_MNT_ID is available since Linux 5.8 and fdinfo's mnt_id since 3.15.
    if let Ok(stat) = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        && stat.stx_mask & StatxFlags::MNT_ID.bits() != 0
    {
        return Some(stat.stx_mnt_id);
    }
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    fdinfo_mount_id(&info)
}

#[cfg(target_os = "linux")]
fn fdinfo_mount_id(info: &str) -> Option<u64> {
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
fn mountinfo_idmapped(mounts: &[u8], id: u64) -> Option<bool> {
    let id = id.to_string();
    for line in mounts.split(|&byte| byte == b'\n') {
        let mut fields = line.split(|&byte| byte == b' ');
        if fields.next() != Some(id.as_bytes()) {
            continue;
        }
        // After ID, parent ID, device, root and mount point come the mount
        // options. The optional fields end at "-" before the three FS fields.
        let mut options = fields.nth(4)?.split(|&byte| byte == b',');
        if !matches!(options.next(), Some(b"rw" | b"ro")) {
            return None;
        }
        fields.find(|&field| field == b"-")?;
        return (fields.count() == 3).then(|| options.any(|option| option == b"idmapped"));
    }
    None
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "powerpc64",
        target_arch = "s390x"
    )
))]
fn statmount_idmapped(fd: BorrowedFd<'_>) -> Option<bool> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    const STATMOUNT: libc::c_long = 457;
    const MNT_BASIC: u64 = 2;
    const IDMAP: u64 = 0x10_0000;
    const UNIQUE: StatxFlags = StatxFlags::from_bits_retain(libc::STATX_MNT_ID_UNIQUE);
    #[repr(C)]
    struct Request {
        size: u32,
        spare: u32,
        id: u64,
        mask: u64,
    }
    let stat = statx(fd, "", AtFlags::EMPTY_PATH, UNIQUE).ok()?;
    if stat.stx_mask & UNIQUE.bits() == 0 {
        return None;
    }
    let request = Request {
        size: 24,
        spare: 0,
        id: stat.stx_mnt_id,
        mask: MNT_BASIC,
    };
    // The fixed statmount buffer is 512 bytes. Its mask and mount attributes
    // are u64 fields at offsets 8 and 64.
    let mut reply = [0_u64; 64];
    // SAFETY: request and reply use the statmount ABI. The buffer is writable
    // and the kernel is passed its exact byte length, with no variable fields requested.
    let result = unsafe {
        libc::syscall(
            STATMOUNT,
            &raw const request,
            reply.as_mut_ptr(),
            size_of_val(&reply),
            0_u32,
        )
    };
    let [_, mask, _, _, _, _, _, _, attrs, ..] = reply;
    (result == 0 && mask & MNT_BASIC != 0).then_some(attrs & IDMAP != 0)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn mountinfo_uses_the_descriptor_mount_and_its_per_mount_options() {
    let mounts = b"15 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda rw\n\
                   16 15 8:1 /tree /space\\040here rw,idmapped,relatime - ext4 /dev/sda rw\n\
                   17 15 8:1 /tree /idmapped ro - ext4 /dev/sda rw,idmapped\n\
                   18 15 8:1 /tree /truncated rw\n";
    let info = "pos:\t0\nflags:\t0100000\nmnt_id:\t16\nino:\t123\n";
    assert_eq!(fdinfo_mount_id(info), Some(16));
    assert_eq!(fdinfo_mount_id("ino:\t16\n"), None);
    assert_eq!(fdinfo_mount_id("mnt_id:\t?\n"), None);
    assert_eq!(mountinfo_idmapped(mounts, 15), Some(false));
    assert_eq!(mountinfo_idmapped(mounts, 16), Some(true));
    assert_eq!(mountinfo_idmapped(mounts, 17), Some(false));
    assert_eq!(mountinfo_idmapped(mounts, 18), None);
    assert_eq!(mountinfo_idmapped(mounts, 1), None);
}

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
fn set_in(fd: BorrowedFd<'_>, namespace: libc::c_int, name: &[u8], value: &[u8]) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: the borrowed descriptor, terminated name and initialized
    // input slice live through the call; the kernel reads at most its length.
    let written = unsafe {
        libc::extattr_set_fd(
            fd.as_raw_fd(),
            namespace,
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
fn remove_in(fd: BorrowedFd<'_>, namespace: libc::c_int, name: &[u8]) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: the borrowed descriptor and NUL-terminated name stay live
    // through the synchronous call; it does not take ownership of either.
    let result = unsafe { libc::extattr_delete_fd(fd.as_raw_fd(), namespace, name.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "freebsd")]
fn list_in(fd: BorrowedFd<'_>, namespace: libc::c_int, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: a borrowed descriptor and null output with length zero ask
    // for the length without writing to userspace.
    let size = unsafe { libc::extattr_list_fd(fd.as_raw_fd(), namespace, ptr::null_mut(), 0) };
    let size = filled(size, buf.len())?;
    if size == 0 {
        return Ok(0);
    }
    // SAFETY: the borrowed descriptor stays open; the kernel writes at most
    // buf.len() bytes to the initialized, exclusively borrowed slice.
    let got = unsafe {
        libc::extattr_list_fd(
            fd.as_raw_fd(),
            namespace,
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
fn get_in(
    fd: BorrowedFd<'_>,
    namespace: libc::c_int,
    name: &[u8],
    buf: &mut [u8],
) -> io::Result<usize> {
    let name = CString::new(name)?;
    // SAFETY: the descriptor and terminated name live through both calls;
    // a null output with length zero requests only the size.
    let size = unsafe {
        libc::extattr_get_fd(fd.as_raw_fd(), namespace, name.as_ptr(), ptr::null_mut(), 0)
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
            namespace,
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
pub(super) fn set(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    set_in(fd, libc::EXTATTR_NAMESPACE_USER, name, value)
}

#[cfg(target_os = "freebsd")]
pub(super) fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    remove_in(fd, libc::EXTATTR_NAMESPACE_USER, name)
}

#[cfg(target_os = "freebsd")]
pub(super) fn get(fd: BorrowedFd<'_>, name: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    get_in(fd, libc::EXTATTR_NAMESPACE_USER, name, buf)
}

#[cfg(target_os = "freebsd")]
fn list(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    list_in(fd, libc::EXTATTR_NAMESPACE_USER, buf)
}

pub(super) fn get_protected(fd: BorrowedFd<'_>, name: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(target_os = "freebsd")]
    return get_in(fd, libc::EXTATTR_NAMESPACE_SYSTEM, system_name(name)?, buf);
    #[cfg(not(target_os = "freebsd"))]
    get(fd, name, buf)
}

pub(super) fn set_protected(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return set_in(
        fd,
        libc::EXTATTR_NAMESPACE_SYSTEM,
        system_name(name)?,
        value,
    );
    #[cfg(not(target_os = "freebsd"))]
    set(fd, name, value)
}

pub(super) fn remove_protected(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "freebsd")]
    return remove_in(fd, libc::EXTATTR_NAMESPACE_SYSTEM, system_name(name)?);
    #[cfg(not(target_os = "freebsd"))]
    remove(fd, name)
}

#[cfg(target_os = "freebsd")]
fn system_name(name: &[u8]) -> io::Result<&[u8]> {
    name.strip_prefix(b"system.")
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

#[cfg(target_os = "freebsd")]
pub(super) fn with_system_names<T>(
    fd: BorrowedFd<'_>,
    use_names: impl FnOnce(Vec<&[u8]>) -> T,
) -> io::Result<T> {
    listed_names(
        |buf| list_in(fd, libc::EXTATTR_NAMESPACE_SYSTEM, buf),
        use_names,
    )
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
    listed_names(|buf| list(fd, buf), use_names)
}

fn listed_names<T>(
    list: impl Fn(&mut [u8]) -> io::Result<usize>,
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
    match list(&mut small) {
        Ok(n) => return decode(&small, n),
        Err(err) if err.raw_os_error() == Some(libc::ERANGE) => (),
        Err(err) => return Err(err),
    }
    let mut buf = vec![0; 4096];
    loop {
        match list(&mut buf) {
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
