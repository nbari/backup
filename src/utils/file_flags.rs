//! Native flag values. Catalog masks belong to the version's operating system.

use rustix::{fd::BorrowedFd, io::Errno};

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Observation {
    #[default]
    Omitted,
    Unsupported,
    Unreadable,
    Known(u64),
}

impl Observation {
    pub(crate) const fn bits(self) -> Option<u64> {
        match self {
            Self::Known(bits) => Some(bits),
            _ => None,
        }
    }

    pub(crate) fn for_comparison(self, system: System) -> Self {
        match self {
            Self::Known(bits) => Self::Known(bits & !system.table().ignored),
            other => other,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum System {
    Linux,
    Macos,
    Freebsd,
}

impl System {
    #[cfg(target_os = "linux")]
    pub(crate) const NATIVE: Self = Self::Linux;
    #[cfg(target_os = "macos")]
    pub(crate) const NATIVE: Self = Self::Macos;
    #[cfg(target_os = "freebsd")]
    pub(crate) const NATIVE: Self = Self::Freebsd;

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            "freebsd" => Some(Self::Freebsd),
            _ => None,
        }
    }

    pub(crate) const fn table(self) -> &'static Table {
        match self {
            Self::Linux => &LINUX,
            Self::Macos => &MACOS,
            Self::Freebsd => &FREEBSD,
        }
    }
}

pub(crate) struct Table {
    pub given: u64,
    // Known flags with a platform or filesystem-specific effect.
    pub reported: u64,
    pub ignored: u64,
    pub blocks_children: u64,
    pub blocks_replacement: u64,
    pub root: u64,
    names: &'static [(u64, &'static str)],
}

impl Table {
    pub(crate) fn name(&self, bit: u64) -> Option<&'static str> {
        self.names
            .iter()
            .find_map(|&(flag, name)| (flag == bit).then_some(name))
    }
}

// linux/fs.h. The given bits have the same meaning across Linux filesystems.
// Report policy bits, including ones inherited from a directory. F2FS can
// set COMPR by default and Btrfs can set NOCOMP when compression fails.
const LINUX: Table = Table {
    given: 0x0001_00f8, // FS_SYNC, IMMUTABLE, APPEND, NODUMP, NOATIME, DIRSYNC
    reported: 0x0000_0003 | 0x0002_c000 | 0x0080_0000 | 0x0200_0000 | 0x2000_0000,
    ignored: 0x0000_3f04 | 0x007c_0000 | 0xd000_0000, // COMPR, DIRTY, COMPRBLK, NOCOMP, ENCRYPT, INDEX, IMAGIC, HUGE_FILE, EXTENT, VERITY, EA_INODE, EOFBLOCKS, INLINE_DATA, CASEFOLD, RESERVED
    blocks_children: 0x30,
    blocks_replacement: 0x30,
    root: 0x30,
    names: &[
        (0x01, "secure deletion"),
        (0x02, "undelete"),
        (0x08, "synchronous"),
        (0x10, "immutable"),
        (0x20, "append-only"),
        (0x40, "nodump"),
        (0x80, "no access time updates"),
        (0x4000, "journal data"),
        (0x8000, "no tail packing"),
        (0x0001_0000, "synchronous directory updates"),
        (0x0002_0000, "top-level directory"),
        (0x0080_0000, "no copy-on-write"),
        (0x0200_0000, "direct access"),
        (0x2000_0000, "inherit project ID"),
    ],
};

// Darwin sys/stat.h. Restricted and firmlink are system policies. The
// compressed, tracked, data-vault and dataless bits describe system state.
const MACOS: Table = Table {
    given: 0x0017_800f, // UF_NODUMP, IMMUTABLE, APPEND, OPAQUE, HIDDEN; SF_ARCHIVED, IMMUTABLE, APPEND, NOUNLINK
    reported: 0x0088_0000, // SF_RESTRICTED, FIRMLINK
    ignored: 0x4000_00e0, // UF_COMPRESSED, TRACKED, DATAVAULT; SF_DATALESS
    blocks_children: 0x000e_0006, // user/system immutable and append, and restricted
    blocks_replacement: 0x001e_0006, // also system nounlink
    root: 0x0017_0000,
    names: &[
        (0x0001, "nodump"),
        (0x0002, "user immutable"),
        (0x0004, "user append-only"),
        (0x0008, "opaque directory"),
        (0x8000, "hidden"),
        (0x0001_0000, "system archived"),
        (0x0002_0000, "system immutable"),
        (0x0004_0000, "system append-only"),
        (0x0008_0000, "restricted"),
        (0x0010_0000, "system no-unlink"),
        (0x0080_0000, "firmlink"),
    ],
};

// FreeBSD sys/stat.h. The Windows interoperability bits can be set by
// the owner. Opaque affects union mounts. ZFS updates UF_ARCHIVE itself.
const FREEBSD: Table = Table {
    given: 0x0017_9297, // UF_NODUMP, IMMUTABLE, APPEND, NOUNLINK, SYSTEM, OFFLINE, READONLY, HIDDEN; SF_ARCHIVED, IMMUTABLE, APPEND, NOUNLINK
    reported: 0x0408,   // UF_OPAQUE, REPARSE
    ignored: 0x0020_0960, // UF_COMPRESSED, TRACKED, SPARSE, ARCHIVE; SF_SNAPSHOT
    blocks_children: 0x0006_0006, // user/system immutable and append
    blocks_replacement: 0x0016_0016, // also user/system nounlink, not UF_READONLY
    root: MACOS.root,
    names: &[
        (0x0001, "nodump"),
        (0x0002, "user immutable"),
        (0x0004, "user append-only"),
        (0x0008, "opaque directory"),
        (0x0010, "user no-unlink"),
        (0x0080, "Windows system file"),
        (0x0200, "offline"),
        (0x0400, "reparse point"),
        (0x1000, "read-only"),
        (0x8000, "hidden"),
        (0x0001_0000, "system archived"),
        (0x0002_0000, "system immutable"),
        (0x0004_0000, "system append-only"),
        (0x0010_0000, "system no-unlink"),
    ],
};

#[cfg(target_os = "linux")]
pub(crate) fn capture(fd: BorrowedFd<'_>) -> Observation {
    match read(fd) {
        Ok(bits) => Observation::Known(bits & !LINUX.ignored),
        Err(err) if unsupported(err) => Observation::Unsupported,
        Err(_) => Observation::Unreadable,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn unsupported(err: Errno) -> bool {
    matches!(
        err,
        Errno::NOTTY | Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn read(fd: BorrowedFd<'_>) -> rustix::io::Result<u64> {
    rustix::fs::ioctl_getflags(fd).map(|flags| u64::from(flags.bits()))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read(fd: BorrowedFd<'_>) -> rustix::io::Result<u64> {
    rustix::fs::fstat(fd).map(|stat| u64::from(stat.st_flags))
}

pub(crate) fn from_stat(stat: &rustix::fs::Stat) -> Observation {
    #[cfg(target_os = "linux")]
    {
        let _ = stat;
        Observation::Omitted
    }
    #[cfg(not(target_os = "linux"))]
    Observation::Known(u64::from(stat.st_flags))
}

#[cfg(target_os = "linux")]
pub(crate) fn write(fd: BorrowedFd<'_>, bits: u64) -> rustix::io::Result<()> {
    let bits = u32::try_from(bits).map_err(|_| Errno::INVAL)?;
    rustix::fs::ioctl_setflags(fd, rustix::fs::IFlags::from_bits_retain(bits))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn write(fd: BorrowedFd<'_>, bits: u64) -> rustix::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let bits = u32::try_from(bits).map_err(|_| Errno::INVAL)?;
    // SAFETY: fd remains held throughout the call and the mask is native.
    #[cfg(target_os = "freebsd")]
    let bits = libc::c_ulong::from(bits);
    if unsafe { libc::fchflags(fd.as_raw_fd(), bits) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .map_or(Errno::IO, Errno::from_raw_os_error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_flag_tables_classify_the_header_masks() {
        for (system, given, reported, ignored, children, replacement, root) in [
            (
                System::Linux,
                0x0001_00f8,
                0x2282_c003,
                0xd07c_3f04,
                0x30,
                0x30,
                0x30,
            ),
            (
                System::Macos,
                0x0017_800f,
                0x0088_0000,
                0x4000_00e0,
                0x000e_0006,
                0x001e_0006,
                0x0017_0000,
            ),
            (
                System::Freebsd,
                0x0017_9297,
                0x408,
                0x0020_0960,
                0x0006_0006,
                0x0016_0016,
                0x0017_0000,
            ),
        ] {
            let table = system.table();
            assert_eq!(
                (
                    table.given,
                    table.reported,
                    table.ignored,
                    table.blocks_children,
                    table.blocks_replacement,
                    table.root
                ),
                (given, reported, ignored, children, replacement, root)
            );
            assert_eq!(given & (reported | ignored), 0);
            assert_eq!(reported & ignored, 0);
            assert_eq!(children & !replacement, 0);
            assert_eq!(replacement & !(given | reported), 0);
            assert_eq!(root & !given, 0);
            let mut named = 0;
            for &(bit, name) in table.names {
                assert!(bit.is_power_of_two());
                assert_eq!(bit & named, 0);
                assert_eq!(table.name(bit), Some(name));
                named |= bit;
            }
            assert_eq!(named, given | reported);
            let unknown = 1 << 63;
            assert_eq!(
                Observation::Known(given | ignored | unknown).for_comparison(system),
                Observation::Known(given | unknown)
            );
        }
    }
}
