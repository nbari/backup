//! What a scan observes of a file: the attributes a restore applies, and the
//! stat signature that a later scan compares to tell whether the file has to be
//! read again.

use super::file_flags::{self, Observation as Flags, System};
use rustix::{
    fd::{BorrowedFd, OwnedFd},
    fs::{self, AtFlags, FileType},
};
use std::{
    ffi::OsStr,
    fs::Metadata,
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How close to the clock a file's mtime or ctime may be for its observation
/// to be trusted by the next scan. A file changed again within the same tick
/// of its filesystem's clock can keep its size and both times: 3 s covers
/// FAT's 2 s, HFS+, UFS and the coarse Linux clock, with room for the lag of
/// the clock that stamps the file. Tests wait for a shorter one.
#[cfg(not(test))]
pub const RACY_MARGIN: Duration = Duration::from_secs(3);
#[cfg(test)]
pub const RACY_MARGIN: Duration = Duration::from_millis(100);

/// What a restore applies to a file besides its content.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Attributes {
    /// The permission bits of `st_mode` (with set-id and sticky), without the
    /// file type: the kind of an entry is kept apart.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The modification time: seconds since the Unix epoch, and nanoseconds
    /// past them, each as the system gives it (a time before 1678 or after
    /// 2262 does not fit in nanoseconds alone).
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub birth_time: Option<(i64, u32)>,
    pub flags: Flags,
}

impl Attributes {
    pub(crate) fn for_comparison(mut self) -> Self {
        self.flags = self.flags.for_comparison(System::NATIVE);
        self
    }

    pub(crate) fn same_access(self, other: Self) -> bool {
        (self.mode, self.uid, self.gid) == (other.mode, other.uid, other.gid)
    }
}

/// An entry that is not a regular file, with what a restore needs to make it
/// again. It has no content, and nothing of it is read but its link target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Special {
    Directory,
    /// A symbolic link and the bytes it holds. It is never followed.
    Symlink(PathBuf),
    Fifo,
    Socket,
    CharDevice {
        major: u32,
        minor: u32,
    },
    BlockDevice {
        major: u32,
        minor: u32,
    },
}

impl Special {
    /// What the entry at `path`, whose `lstat` is `metadata`, is; `None` for a
    /// regular file.
    ///
    /// # Errors
    /// Returns an error if a link's target cannot be read (the link was
    /// replaced since `metadata` was taken, for one).
    pub fn of(path: &Path, metadata: &Metadata) -> io::Result<Option<Self>> {
        let file_type = metadata.file_type();
        let device = || {
            let rdev = rustix::fs::Dev::try_from(metadata.rdev()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "a device number out of range")
            })?;
            Ok::<_, io::Error>((rustix::fs::major(rdev), rustix::fs::minor(rdev)))
        };
        Ok(Some(if file_type.is_file() {
            return Ok(None);
        } else if file_type.is_dir() {
            Self::Directory
        } else if file_type.is_symlink() {
            Self::Symlink(std::fs::read_link(path)?)
        } else if file_type.is_fifo() {
            Self::Fifo
        } else if file_type.is_socket() {
            Self::Socket
        } else if file_type.is_char_device() {
            let (major, minor) = device()?;
            Self::CharDevice { major, minor }
        } else if file_type.is_block_device() {
            let (major, minor) = device()?;
            Self::BlockDevice { major, minor }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an entry of a kind this system does not name",
            ));
        }))
    }

    /// What the entry whose `statat` (not following a link) is `stat` is,
    /// as [`Special::of`] tells it; `read_link` reads a link's bytes. `None`
    /// for a regular file.
    ///
    /// # Errors
    /// Returns an error if a link's target cannot be read.
    pub fn of_stat(
        stat: &rustix::fs::Stat,
        read_link: impl FnOnce() -> io::Result<PathBuf>,
    ) -> io::Result<Option<Self>> {
        let stat = EntryStat::from_stat(stat);
        Self::of_kind(stat.kind, stat.rdev, read_link)
    }

    pub(crate) fn of_kind(
        kind: FileType,
        (major, minor): (u32, u32),
        read_link: impl FnOnce() -> io::Result<PathBuf>,
    ) -> io::Result<Option<Self>> {
        Ok(Some(match kind {
            FileType::RegularFile => return Ok(None),
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink(read_link()?),
            FileType::Fifo => Self::Fifo,
            FileType::Socket => Self::Socket,
            FileType::CharacterDevice => Self::CharDevice { major, minor },
            FileType::BlockDevice => Self::BlockDevice { major, minor },
            FileType::Unknown => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "an entry of a kind this system does not name",
                ));
            }
        }))
    }

    /// The catalog's word for its kind (`Entries.kind`).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Directory => "dir",
            Self::Symlink(_) => "symlink",
            Self::Fifo => "fifo",
            Self::Socket => "socket",
            Self::CharDevice { .. } => "char",
            Self::BlockDevice { .. } => "block",
        }
    }
}

/// What a scan compares to tell a file that may have changed from one that has
/// not: all of it but `nlink`. A volume that is mounted where another was
/// (a clone of a disk, a snapshot) can show a file with the same number, size
/// and times, to the nanosecond, and other bytes: the device tells it apart.
/// A filesystem mounted again under another device number is read again,
/// once.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Signature {
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u64,
}

impl Signature {
    pub(crate) fn has_saturated_time(&self) -> bool {
        [self.mtime_ns, self.ctime_ns]
            .into_iter()
            .any(|time| matches!(time, i64::MIN | i64::MAX))
    }

    /// Whether a file with this signature is the file seen with `cached`.
    #[must_use]
    pub fn matches(&self, cached: &Self) -> bool {
        self.matches_but(cached, Unchecked::NONE)
    }

    /// Whether a file with this signature is the file seen with `cached`,
    /// the fields in `unchecked` left out of the comparison.
    #[must_use]
    pub fn matches_but(&self, cached: &Self, unchecked: Unchecked) -> bool {
        self.size == cached.size
            && self.mtime_ns == cached.mtime_ns
            && (unchecked.has(Unchecked::CTIME) || self.ctime_ns == cached.ctime_ns)
            && (unchecked.has(Unchecked::INO) || self.ino == cached.ino)
            && self.dev == cached.dev
    }

    /// The fields of `unchecked` in which this signature and `cached`
    /// differ: what a match that left them out did not check.
    #[must_use]
    pub fn differing(&self, cached: &Self, unchecked: Unchecked) -> Unchecked {
        let mut differing = Unchecked::NONE;
        if unchecked.has(Unchecked::INO) && self.ino != cached.ino {
            differing = differing.with(Unchecked::INO);
        }
        if unchecked.has(Unchecked::CTIME) && self.ctime_ns != cached.ctime_ns {
            differing = differing.with(Unchecked::CTIME);
        }
        differing
    }
}

/// Fields of a [`Signature`] that a comparison with the stat cache leaves
/// out: the inode number (a filesystem that makes them up, `--ignore-inode`)
/// and the change time (FAT and exFAT keep none, `--ignore-ctime`). A cache
/// row keeps those its observation was not checked on (`StatCache.weak`,
/// these bits), and a scan that compares one of them reads the file again.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Unchecked(u8);

impl Unchecked {
    pub const NONE: Self = Self(0);
    pub const INO: Self = Self(1);
    pub const CTIME: Self = Self(2);

    /// These fields and those of `other`.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every field of `other` is one of these.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bits the catalog keeps.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The fields the catalog keeps as `bits`; a bit it does not name is
    /// kept as it is, and so never left out by a scan.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }
}

/// A file as a scan saw it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Observed {
    pub attributes: Attributes,
    pub signature: Signature,
}

impl Observed {
    /// What `metadata` (of a `stat`, an `lstat` or an `fstat`) says.
    #[must_use]
    pub fn of(metadata: &Metadata) -> Self {
        Self {
            attributes: Attributes {
                mode: metadata.mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
                mtime_sec: metadata.mtime(),
                mtime_nsec: timestamp_fraction(metadata.mtime_nsec()).unwrap_or_default(),
                birth_time: metadata_birth_time(metadata),
                #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                flags: Flags::Known(metadata_flags(metadata)),
                #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
                flags: Flags::Omitted,
            },
            signature: Signature {
                size: metadata.size(),
                mtime_ns: nanos(metadata.mtime(), metadata.mtime_nsec()),
                ctime_ns: nanos(metadata.ctime(), metadata.ctime_nsec()),
                ino: metadata.ino(),
                dev: metadata.dev(),
                nlink: metadata.nlink(),
            },
        }
    }

    /// What `stat` (of a `statat` or an `fstat`) says, as [`Observed::of`]
    /// tells it of the same file.
    #[must_use]
    #[allow(
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
        clippy::unnecessary_cast,
        clippy::useless_conversion
    )]
    pub fn of_stat(stat: &rustix::fs::Stat) -> Self {
        let (mtime, mtime_nsec) = (stat.st_mtime as i64, stat.st_mtime_nsec as i64);
        Self {
            attributes: Attributes {
                mode: (stat.st_mode as u32) & 0o7777,
                uid: stat.st_uid,
                gid: stat.st_gid,
                mtime_sec: mtime,
                mtime_nsec: timestamp_fraction(mtime_nsec).unwrap_or_default(),
                #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                birth_time: birth_time(
                    stat.st_birthtime as i64,
                    stat.st_birthtime_nsec as i64,
                    true,
                ),
                #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
                birth_time: None,
                flags: file_flags::from_stat(stat),
            },
            signature: Signature {
                size: stat.st_size as u64,
                mtime_ns: nanos(mtime, mtime_nsec),
                ctime_ns: nanos(stat.st_ctime as i64, stat.st_ctime_nsec as i64),
                ino: stat.st_ino as u64,
                dev: stat.st_dev as u64,
                nlink: stat.st_nlink as u64,
            },
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(clippy::unused_self))]
    pub(crate) fn capture_flags(&mut self, fd: BorrowedFd<'_>) {
        #[cfg(target_os = "linux")]
        {
            self.attributes.flags = file_flags::capture(fd);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = fd;
    }

    pub(crate) fn matches_listed_attributes(&self, listed: &Self) -> bool {
        let mut attributes = self.attributes;
        if listed.attributes.flags == Flags::Omitted {
            attributes.flags = Flags::Omitted;
        }
        attributes.for_comparison() == listed.attributes.for_comparison()
    }

    /// Whether the file may change again without its signature showing it:
    /// its mtime or its ctime is within [`RACY_MARGIN`] of `clock`, read just
    /// before the file was looked at (or later than it). The next scan reads
    /// such a file again.
    #[must_use]
    pub fn is_racy(&self, clock: SystemTime) -> bool {
        let clock = clock
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(RACY_MARGIN);
        let bound = i64::try_from(clock.as_nanos()).unwrap_or(i64::MAX);
        self.signature.has_saturated_time()
            || self.signature.mtime_ns >= bound
            || self.signature.ctime_ns >= bound
    }
}

pub(crate) fn unix_time(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => (
            i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            after.subsec_nanos(),
        ),
        Err(before) => {
            let before = before.duration();
            let sec = i64::try_from(before.as_secs())
                .unwrap_or(i64::MAX)
                .saturating_neg();
            let nsec = before.subsec_nanos();
            if nsec == 0 {
                (sec, 0)
            } else {
                (sec.saturating_sub(1), 1_000_000_000 - nsec)
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn metadata_flags(metadata: &Metadata) -> u64 {
    use std::os::macos::fs::MetadataExt as _;
    u64::from(metadata.st_flags())
}

#[cfg(target_os = "freebsd")]
fn metadata_flags(metadata: &Metadata) -> u64 {
    use std::os::freebsd::fs::MetadataExt as _;
    u64::from(metadata.st_flags())
}

fn timestamp_fraction(nanoseconds: i64) -> Option<u32> {
    u32::try_from(nanoseconds)
        .ok()
        .filter(|&ns| ns < 1_000_000_000)
}

fn birth_time(seconds: i64, nanoseconds: i64, native_sentinels: bool) -> Option<(i64, u32)> {
    let fraction = timestamp_fraction(nanoseconds)?;
    if native_sentinels && fraction == 0 && matches!(seconds, -1 | 0) {
        return None;
    }
    Some((seconds, fraction))
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn metadata_birth_time(metadata: &Metadata) -> Option<(i64, u32)> {
    #[cfg(target_os = "freebsd")]
    use std::os::freebsd::fs::MetadataExt as _;
    #[cfg(target_os = "macos")]
    use std::os::macos::fs::MetadataExt as _;
    birth_time(metadata.st_birthtime(), metadata.st_birthtime_nsec(), true)
}

#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
fn metadata_birth_time(metadata: &Metadata) -> Option<(i64, u32)> {
    let (seconds, nanoseconds) = unix_time(metadata.created().ok()?);
    birth_time(seconds, i64::from(nanoseconds), false)
}

/// Type and metadata from a single native observation.
#[derive(Clone, Copy)]
pub(crate) struct EntryStat {
    pub kind: FileType,
    pub observed: Observed,
    pub rdev: (u32, u32),
    pub mount_id: Option<u64>,
    #[cfg(target_os = "linux")]
    pub mount_root: Option<bool>,
}

impl EntryStat {
    pub(crate) fn at(directory: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<Self> {
        let fallback = || {
            fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
                .map(|stat| Self::from_stat(&stat))
        };
        #[cfg(target_os = "linux")]
        return Self::linux(directory, name, AtFlags::SYMLINK_NOFOLLOW, fallback);
        #[cfg(not(target_os = "linux"))]
        fallback()
    }

    pub(crate) fn held(fd: BorrowedFd<'_>) -> rustix::io::Result<Self> {
        let fallback = || fs::fstat(fd).map(|stat| Self::from_stat(&stat));
        #[cfg(target_os = "linux")]
        return Self::linux(fd, OsStr::new(""), AtFlags::EMPTY_PATH, fallback);
        #[cfg(not(target_os = "linux"))]
        fallback()
    }

    fn from_stat(stat: &fs::Stat) -> Self {
        #[allow(clippy::useless_conversion)]
        let rdev = fs::Dev::from(stat.st_rdev);
        Self {
            kind: FileType::from_raw_mode(stat.st_mode),
            observed: Observed::of_stat(stat),
            rdev: (fs::major(rdev), fs::minor(rdev)),
            mount_id: None,
            #[cfg(target_os = "linux")]
            mount_root: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn linux(
        fd: BorrowedFd<'_>,
        name: &OsStr,
        flags: AtFlags,
        fallback: impl FnOnce() -> rustix::io::Result<Self>,
    ) -> rustix::io::Result<Self> {
        use fs::StatxFlags;
        Self::statx_or(
            &fs::statx(
                fd,
                name,
                flags | AtFlags::STATX_SYNC_AS_STAT,
                StatxFlags::BASIC_STATS | StatxFlags::BTIME | StatxFlags::MNT_ID,
            ),
            fallback,
        )
    }

    #[cfg(target_os = "linux")]
    fn statx_or(
        result: &rustix::io::Result<fs::Statx>,
        fallback: impl FnOnce() -> rustix::io::Result<Self>,
    ) -> rustix::io::Result<Self> {
        match statx_if_available(result)? {
            Some(stat) => Ok(Self::from_statx(stat)),
            None => fallback(),
        }
    }

    #[cfg(target_os = "linux")]
    fn from_statx(stat: &fs::Statx) -> Self {
        use fs::{StatxAttributes, StatxFlags, makedev};
        let mask = StatxFlags::from_bits_retain(stat.stx_mask);
        let mtime = stat.stx_mtime;
        let ctime = stat.stx_ctime;
        let birth = stat.stx_btime;
        Self {
            kind: FileType::from_raw_mode(u32::from(stat.stx_mode)),
            observed: Observed {
                attributes: Attributes {
                    mode: u32::from(stat.stx_mode) & 0o7777,
                    uid: stat.stx_uid,
                    gid: stat.stx_gid,
                    mtime_sec: mtime.tv_sec,
                    mtime_nsec: timestamp_fraction(i64::from(mtime.tv_nsec)).unwrap_or_default(),
                    birth_time: mask
                        .contains(StatxFlags::BTIME)
                        .then(|| birth_time(birth.tv_sec, i64::from(birth.tv_nsec), false))
                        .flatten(),
                    flags: Flags::Omitted,
                },
                signature: Signature {
                    size: stat.stx_size,
                    mtime_ns: nanos(mtime.tv_sec, i64::from(mtime.tv_nsec)),
                    ctime_ns: nanos(ctime.tv_sec, i64::from(ctime.tv_nsec)),
                    ino: stat.stx_ino,
                    dev: makedev(stat.stx_dev_major, stat.stx_dev_minor),
                    nlink: u64::from(stat.stx_nlink),
                },
            },
            rdev: (stat.stx_rdev_major, stat.stx_rdev_minor),
            mount_id: mask.contains(StatxFlags::MNT_ID).then_some(stat.stx_mnt_id),
            mount_root: stat
                .stx_attributes_mask
                .contains(StatxAttributes::MOUNT_ROOT)
                .then(|| stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)),
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(clippy::unused_self))]
    pub(crate) fn is_mount_root(self, fd: &OwnedFd, path: &Path) -> Option<bool> {
        #[cfg(target_os = "linux")]
        {
            let _ = (fd, path);
            self.mount_root
        }
        #[cfg(not(target_os = "linux"))]
        is_mount_root(fd, path)
    }
}

/// A missing syscall or a sandbox policy leaves the extra fields unavailable.
#[cfg(target_os = "linux")]
pub(crate) fn statx_if_available(
    result: &rustix::io::Result<fs::Statx>,
) -> rustix::io::Result<Option<&fs::Statx>> {
    match result {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::PERM) => Ok(None),
        Err(err) => Err(*err),
    }
}

/// Seconds and nanoseconds as nanoseconds since the epoch, saturated.
fn nanos(seconds: i64, nanoseconds: i64) -> i64 {
    let Some(fraction) = timestamp_fraction(nanoseconds) else {
        return i64::MIN;
    };
    let nanos = i128::from(seconds) * 1_000_000_000 + i128::from(fraction);
    i64::try_from(nanos).unwrap_or(if nanos < 0 { i64::MIN } else { i64::MAX })
}

/// Whether the directory `fd` (at `path`) is the root of a mount, where
/// the system tells: on Linux by the mount root flag (a btrfs subvolume
/// has a device of its own and is no mount point). `None`: it does not
/// tell, and another device than the parent's is taken for one.
#[cfg(target_os = "linux")]
#[must_use]
pub fn is_mount_root(fd: &OwnedFd, _path: &Path) -> Option<bool> {
    use rustix::fs::{AtFlags, StatxAttributes, StatxFlags, statx};
    let stat = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::BASIC_STATS).ok()?;
    stat.stx_attributes_mask
        .contains(StatxAttributes::MOUNT_ROOT)
        .then(|| stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT))
}

/// Whether the directory `fd` (at `path`) is the root of a mount: the
/// filesystem it is on is mounted at `path` (a null mount included).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[must_use]
pub fn is_mount_root(fd: &OwnedFd, path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    let filesystem = rustix::fs::fstatfs(fd).ok()?;
    Some({
        #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
        let on: Vec<u8> = filesystem
            .f_mntonname
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte as u8)
            .collect();
        on == path.as_os_str().as_bytes()
    })
}

/// Whether the directory `fd` is the root of a mount: not told here.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
#[must_use]
pub fn is_mount_root(_fd: &OwnedFd, _path: &Path) -> Option<bool> {
    None
}

/// Whether something is mounted on the directory held open as `fd` (at
/// `path`): it is the root of a mount ([`is_mount_root`]). On Linux only
/// the mount root flag tells: a directory of the same filesystem mounted on
/// another (a bind mount) has the device of the directory above it, so
/// where the flag is not given the answer is an error, never "nothing". On
/// macOS and FreeBSD, where the mount's name is not `path` (as when `path`
/// goes through a link), something is mounted when the directory is on
/// another device than the one above it, `..` of the one held, not of the
/// path; a mount of the same device reached through another name is not
/// told there.
///
/// # Errors
/// Returns an error if the directory or the one above it cannot be looked
/// at, or, on Linux, if the system does not tell whether it is a mount root.
pub fn mounted_on(fd: &OwnedFd, path: &Path) -> rustix::io::Result<bool> {
    use rustix::fs::{AtFlags, fstat, statat};
    mounted_by(is_mount_root(fd, path), cfg!(target_os = "linux"), || {
        let own = fstat(fd)?;
        let above = statat(fd, "..", AtFlags::empty())?;
        Ok(own.st_dev != above.st_dev)
    })
}

/// [`mounted_on`] from what the system `told` of the mount root: a root is
/// one; where only the flag tells (`flag_alone`, Linux) no answer is an
/// error and "no root" is nothing mounted; elsewhere `other_device` decides.
fn mounted_by(
    told: Option<bool>,
    flag_alone: bool,
    other_device: impl FnOnce() -> rustix::io::Result<bool>,
) -> rustix::io::Result<bool> {
    match (told, flag_alone) {
        (Some(true), _) => Ok(true),
        (Some(false), true) => Ok(false),
        (None, true) => Err(rustix::io::Errno::NOSYS),
        (_, false) => other_device(),
    }
}

/// Give `file`, which this process has just made beside a catalog whose
/// attributes are `catalog`, to the catalog's owner and group when the
/// process runs as root: what root makes there (the reader lock, the copy a
/// rollback trial needs, a skipped-files log) must not leave the catalog's owner
/// unable to run the backup. Anyone else makes it as their own.
///
/// # Errors
/// Returns an error if root cannot change the file's owner.
pub fn give_to_catalog_owner(
    file: impl rustix::fd::AsFd,
    catalog: &rustix::fs::Stat,
) -> rustix::io::Result<()> {
    use rustix::fs::{Gid, Uid, fchown};
    if rustix::process::geteuid().is_root() {
        fchown(
            file,
            Some(Uid::from_raw(catalog.st_uid)),
            Some(Gid::from_raw(catalog.st_gid)),
        )?;
    }
    Ok(())
}

/// An unsigned 64-bit value as the catalog keeps it: the same bits in a signed
/// integer.
#[must_use]
pub const fn to_stored(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

pub(crate) fn check_owner(path: &Path, uid: u32, expected: u32) -> anyhow::Result<()> {
    anyhow::ensure!(
        uid == expected,
        "{}",
        owner_advice(path, uid, Some(expected))
    );
    Ok(())
}

/// Ownership alone does not establish a right to take over an entry. Only
/// the catalog owner gets advice about recovering a foreign leftover.
pub(crate) fn owner_advice(path: &Path, uid: u32, catalog: Option<u32>) -> String {
    let path = crate::utils::format::escaped_path(path);
    let observed = account(uid);
    match catalog {
        Some(owner) if owner != rustix::process::geteuid().as_raw() => format!(
            "This belongs to {observed}. Run this command as the backup's owner, {}, \
             or check access:\n{path}",
            account(owner)
        ),
        Some(owner) if uid != owner => format!(
            "This belongs to another user, {observed}. Stop backup commands and ask root to give it \
             back to {} with chown after checking the path and its contents:\n{path}",
            account(owner)
        ),
        _ => format!("This belongs to {observed}. Check access:\n{path}"),
    }
}

pub(crate) fn account(uid: u32) -> String {
    let number = uid.to_string();
    if let Ok(output) = std::process::Command::new("/usr/bin/id")
        .args(["-un", &number])
        .output()
        && output.status.success()
        && let Ok(name) = std::str::from_utf8(&output.stdout)
        && let Some(name) = name.strip_suffix('\n')
        && !name.is_empty()
    {
        return format!("{} (uid {uid})", crate::utils::format::escaped_text(name));
    }
    format!("uid {uid}")
}

/// The unsigned 64-bit value the catalog keeps as `stored`.
#[must_use]
pub const fn from_stored(stored: i64) -> u64 {
    u64::from_ne_bytes(stored.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn birth_times_distinguish_native_sentinels_from_valid_fractions() {
        for (sec, nsec, native, expected) in [
            (0, 0, false, Some((0, 0))),
            (0, 0, true, None),
            (-1, 0, true, None),
            (-1, -1, true, None),
            (-2, 750_000_000, true, Some((-2, 750_000_000))),
            (5, 1_000_000_000, false, None),
            (5, 1_000_000_000, true, None),
        ] {
            assert_eq!(birth_time(sec, nsec, native), expected);
        }
    }
    use anyhow::Result;
    use std::os::unix::ffi::OsStrExt;

    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_denial_uses_the_native_stat_fallback_and_its_error() -> Result<()> {
        use rustix::{fd::AsFd as _, io::Errno};

        let file = tempfile::NamedTempFile::new()?;
        let at = || {
            fs::statat(fs::CWD, file.path(), AtFlags::SYMLINK_NOFOLLOW)
                .map(|stat| EntryStat::from_stat(&stat))
        };
        let held = || fs::fstat(file.as_fd()).map(|stat| EntryStat::from_stat(&stat));
        for blocked in [Errno::PERM, Errno::NOSYS] {
            let by_name = EntryStat::statx_or(&Err(blocked), at)?;
            let by_fd = EntryStat::statx_or(&Err(blocked), held)?;
            assert_eq!(by_name.kind, FileType::RegularFile);
            assert_eq!(by_name.observed, by_fd.observed);
            assert_eq!(by_name.mount_id, None);
            assert_eq!(
                EntryStat::statx_or(&Err(blocked), || Err(Errno::NOENT)).err(),
                Some(Errno::NOENT)
            );
        }
        assert_eq!(
            EntryStat::statx_or(&Err(Errno::ACCESS), held).err(),
            Some(Errno::ACCESS)
        );
        Ok(())
    }

    #[test]
    fn timestamps_that_do_not_fit_a_signature_are_still_racy() {
        assert_eq!(
            nanos(-9_223_372_037, 999_999_999),
            -9_223_372_036_000_000_001
        );
        assert_eq!(nanos(i64::MIN, 123), i64::MIN);
        assert_eq!(nanos(i64::MAX, 123), i64::MAX);
        let mut observed = Observed::default();
        observed.signature.ctime_ns = nanos(i64::MIN, 123);
        assert!(observed.is_racy(SystemTime::now()));
    }

    /// Where only the mount root flag tells (Linux), no answer is an error:
    /// the device of the directory above says nothing of a bind mount, so it
    /// is not asked. Elsewhere the device decides when the name does not.
    #[test]
    fn without_the_mount_root_flag_nothing_is_taken_for_unmounted() {
        let never = || -> rustix::io::Result<bool> { Err(rustix::io::Errno::IO) };
        assert_eq!(mounted_by(Some(true), true, never), Ok(true));
        assert_eq!(mounted_by(Some(false), true, never), Ok(false));
        assert_eq!(
            mounted_by(None, true, || Ok(false)),
            Err(rustix::io::Errno::NOSYS)
        );
        assert_eq!(mounted_by(Some(true), false, never), Ok(true));
        assert_eq!(mounted_by(Some(false), false, || Ok(true)), Ok(true));
        assert_eq!(mounted_by(Some(false), false, || Ok(false)), Ok(false));
        assert_eq!(mounted_by(None, false, || Ok(true)), Ok(true));
        assert_eq!(mounted_by(None, false, never), Err(rustix::io::Errno::IO));
    }

    #[test]
    fn a_signature_is_what_a_stat_says() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("f");
        std::fs::write(&path, b"12345")?;
        let then = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_modified(then)?;
        let observed = Observed::of(&std::fs::symlink_metadata(&path)?);
        let metadata = std::fs::metadata(&path)?;

        assert_eq!(observed.signature.size, 5);
        assert_eq!(observed.signature.ino, metadata.ino());
        assert_eq!(observed.attributes.mode, metadata.mode() & 0o7777);
        let since = then.duration_since(UNIX_EPOCH)?;
        assert_eq!(
            observed.attributes.mtime_sec,
            i64::try_from(since.as_secs())?
        );
        assert_eq!(observed.attributes.mtime_nsec, since.subsec_nanos());
        assert_eq!(
            observed.signature.mtime_ns,
            i64::try_from(since.as_nanos())?
        );
        // Its ctime is now: racy now, not once the margin has passed.
        assert!(observed.is_racy(SystemTime::now()));
        assert!(!observed.is_racy(SystemTime::now() + RACY_MARGIN + Duration::from_secs(1)));
        Ok(())
    }

    #[test]
    fn an_entry_is_known_by_its_kind() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("f");
        std::fs::write(&file, b"x")?;
        let link = dir.path().join("l");
        let target = PathBuf::from(std::ffi::OsStr::from_bytes(b"../where\nthe link\xff leads"));
        std::os::unix::fs::symlink(&target, &link)?;
        let fifo = dir.path().join("p");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );
        let of = |path: &Path| Special::of(path, &std::fs::symlink_metadata(path)?);

        assert_eq!(of(&file)?, None);
        assert_eq!(of(dir.path())?, Some(Special::Directory));
        assert_eq!(of(&link)?, Some(Special::Symlink(target)));
        assert_eq!(of(&fifo)?, Some(Special::Fifo));
        match of(Path::new("/dev/null"))? {
            Some(null @ Special::CharDevice { .. }) => assert_eq!(null.kind(), "char"),
            other => return Err(anyhow::anyhow!("/dev/null is {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn a_file_dated_in_the_future_is_racy() {
        let mut observed = Observed::default();
        observed.signature.mtime_ns = i64::MAX;
        assert!(observed.is_racy(SystemTime::now()));
        observed.signature.mtime_ns = 0;
        assert!(!observed.is_racy(SystemTime::now()));
    }

    #[test]
    fn an_unsigned_value_is_kept_with_its_bits() {
        for value in [0, 1, u64::MAX, 1 << 63, 12_345] {
            assert_eq!(from_stored(to_stored(value)), value);
        }
        assert_eq!(to_stored(u64::MAX), -1);
    }

    #[test]
    fn a_signature_matches_on_size_times_inode_and_device() {
        let cached = Signature {
            size: 1,
            mtime_ns: 2,
            ctime_ns: 3,
            ino: 4,
            dev: 5,
            nlink: 1,
        };
        assert!(cached.matches(&cached));
        // Another link count is the same file seen again.
        assert!(Signature { nlink: 2, ..cached }.matches(&cached));
        for changed in [
            Signature { size: 9, ..cached },
            Signature {
                mtime_ns: 9,
                ..cached
            },
            Signature {
                ctime_ns: 9,
                ..cached
            },
            Signature { ino: 9, ..cached },
            Signature { dev: 9, ..cached },
        ] {
            assert!(!changed.matches(&cached));
        }
    }

    #[test]
    fn a_field_left_out_is_not_compared_and_is_told_when_it_differs() {
        let cached = Signature {
            size: 1,
            mtime_ns: 2,
            ctime_ns: 3,
            ino: 4,
            dev: 5,
            nlink: 1,
        };
        let (ino, ctime) = (Unchecked::INO, Unchecked::CTIME);
        let both = ino.with(ctime);
        let other_ino = Signature { ino: 9, ..cached };
        let other_ctime = Signature {
            ctime_ns: 9,
            ..cached
        };

        assert!(other_ino.matches_but(&cached, ino));
        assert!(!other_ino.matches_but(&cached, ctime));
        assert!(other_ctime.matches_but(&cached, ctime));
        assert!(!other_ctime.matches_but(&cached, ino));
        // Size, mtime and device are always compared.
        for changed in [
            Signature { size: 9, ..cached },
            Signature {
                mtime_ns: 9,
                ..cached
            },
            Signature { dev: 9, ..cached },
        ] {
            assert!(!changed.matches_but(&cached, both));
        }

        assert_eq!(cached.differing(&cached, both), Unchecked::NONE);
        assert_eq!(other_ino.differing(&cached, both), ino);
        assert_eq!(other_ctime.differing(&cached, both), ctime);
        // A field compared is never told as one left out.
        assert_eq!(other_ino.differing(&cached, ctime), Unchecked::NONE);
        assert!(both.has(ino) && both.has(ctime) && !ino.has(ctime));
        assert!(ino.has(Unchecked::NONE));
        assert_eq!(Unchecked::from_bits(both.bits()), both);
    }
}
