//! The walk of a source directory: what it holds, by the backup's ignore
//! rules, and what of it could not be read.
//!
//! Each directory is opened from the one it is in, never through a link, and
//! is the directory its listing named (by device and file number); its files
//! of rules are read once, and the entries below it are matched against
//! what was read. Whatever cannot be told (a directory that cannot be opened
//! or listed to its end, a file of rules that cannot be read or does not
//! parse, an entry that is gone or changed as it is looked at) is told as
//! [`Walked::Unread`], so that what the version before had there is carried
//! and never taken for deleted.

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use crate::utils::stat::is_mount_root;
use crate::{
    db::sqlite::SqliteCatalog,
    storage::{DestinationKind, Namespace},
    utils::{
        format::escaped_path,
        hash::{ReadObservation, open_plain_at},
        stat::{EntryStat, Observed},
    },
};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fstat, openat, statat},
    io::Errno,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

/// The name of the backup's own files of rules.
pub(crate) const BACKUP_IGNORE_FILE: &str = ".backupignore";
const CACHE_TAG: &str = "CACHEDIR.TAG";
const CACHE_SIGNATURE: &[u8; 43] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Which exclusion rules a walk applies.
#[derive(Clone, Copy, Debug)]
pub struct IgnoreRules {
    pub backupignore: bool,
    pub gitignore: bool,
    pub exclude_caches: bool,
}

impl IgnoreRules {
    #[must_use]
    pub const fn backupignore_only() -> Self {
        Self {
            backupignore: true,
            gitignore: false,
            exclude_caches: false,
        }
    }

    #[must_use]
    pub const fn none() -> Self {
        Self {
            backupignore: false,
            gitignore: false,
            exclude_caches: false,
        }
    }
}

/// A regular file the walk found, with the directory it was listed in, as
/// the walk opened it: whoever reads the file opens it from there, never
/// through its path again (a directory on the way may be replaced by then).
#[derive(Debug)]
pub(crate) struct Listed {
    pub path: PathBuf,
    pub directory: Arc<OwnedFd>,
    pub tag: Option<Box<CacheTag>>,
}

/// A tag already opened and read up to the signature. The file scan can
/// continue from this offset, starting with the saved bytes.
#[derive(Debug)]
pub(crate) struct CacheTag {
    pub file: File,
    pub observation: ReadObservation,
    pub prefix: Vec<u8>,
}

impl CacheTag {
    fn is_valid(&self) -> bool {
        self.prefix == CACHE_SIGNATURE
    }
}

/// Two files listed are the same entry when they are at the same path.
impl PartialEq for Listed {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

impl Eq for Listed {}

/// What a walk finds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Walked {
    /// A regular file to scan.
    File(Listed),
    /// A directory, the one walked included (at depth 0), as the walk
    /// opened it and checked it was the one listed: told once it is, with
    /// the attributes of what was opened.
    Directory { held: Listed, observed: Observed },
    /// Anything else: a symlink (never followed), a pipe, a socket or a
    /// device, with the directory it was listed in.
    Other(Listed),
    /// A directory that a volume is mounted on, with the device and the
    /// file number of the root of what is mounted there, and what the
    /// filesystem there is (it comes after the directory itself, and
    /// before anything in it).
    Mount {
        path: PathBuf,
        dev: u64,
        ino: u64,
        volume: Volume,
    },
    /// A directory on the device `dev`, another than the device `parent`
    /// of the directory it is in, that is no mount point (a btrfs
    /// subvolume): its files are compared as those of `parent` are (it
    /// comes before anything in it).
    Within { dev: u64, parent: u64 },
    /// A name reserved by the caller, left out before looking at it.
    Skipped { path: PathBuf, reason: &'static str },
    /// The directory and its tag were kept, and its other entries left out.
    CacheExcluded(PathBuf),
    /// The directory of this backup at an attached disk destination.
    DestinationExcluded(PathBuf),
    /// The tag could not be checked. The directory is walked as usual.
    CacheTagWarning(String),
    /// What could not be read, nor told absent: the entry at `path`, and
    /// everything below it when `subtree`; `reason` is why.
    Unread {
        path: PathBuf,
        subtree: bool,
        reason: UnreadReason,
    },
}

/// The spelling of a vanished entry in `UnreadRoots`, including earlier rows.
pub(crate) const VANISHED_REASON: &str = "it was gone when it was looked at";

#[cfg(test)]
type BeforeEntry = Box<dyn Fn(&Path) + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    pub(super) static BEFORE_ENTRY: BeforeEntry;
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum UnreadReason {
    Vanished,
    MissingMount(MissingMount, i32),
    CarriedMount(String),
    Other(String),
    Failed(i32, String),
}

impl UnreadReason {
    pub(crate) fn code(&self) -> i32 {
        match self {
            Self::Vanished => libc::ENOENT,
            Self::MissingMount(_, code) | Self::Failed(code, _) => *code,
            Self::Other(_) | Self::CarriedMount(_) => 0,
        }
    }

    pub(crate) fn kind(&self) -> crate::db::sqlite::UnreadKind {
        use crate::db::sqlite::UnreadKind;
        match self {
            Self::Vanished => UnreadKind::Vanished,
            Self::MissingMount(..) | Self::CarriedMount(_) => UnreadKind::Mount,
            Self::Other(_) | Self::Failed(..) => UnreadKind::Other,
        }
    }

    fn errno(err: Errno) -> Self {
        Self::Failed(err.raw_os_error(), err.to_string())
    }

    pub(crate) fn recorded(&self, path: &Path) -> String {
        match self {
            Self::Vanished => VANISHED_REASON.to_owned(),
            Self::MissingMount(kind, _) => kind.reason(path),
            Self::Other(reason) | Self::CarriedMount(reason) | Self::Failed(_, reason) => {
                reason.clone()
            }
        }
    }
}

/// What a scan has to know of the filesystem of a mount point, looked at
/// once for the mount point and not for each of its files.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Volume {
    /// FAT or exFAT: they keep no change time of their own, so a ctime
    /// there is no evidence that a file is unchanged.
    pub no_ctime: bool,
    pub attrs_ctime: bool,
    /// The identity of the volume, which another volume does not share;
    /// `None` when none is told. On Linux it is the `f_fsid` of the
    /// filesystem when that is one of its own, and otherwise the one of its
    /// block device in `/dev/disk/by-uuid` ([`DiskUuids`], read once per run
    /// when a volume needs it). Elsewhere none is told: the `f_fsid` of macOS and FreeBSD
    /// may be the number of the device or of the mount.
    pub id: Option<u64>,
}

impl Volume {
    /// The filesystem of the open `fd`, the root of a mount of the device
    /// `dev`, with the identity told of it, from `disks` if need be.
    fn of(fd: BorrowedFd<'_>, dev: u64, disks: &DiskUuids) -> Self {
        Self::told(
            rustix::fs::fstatfs(fd).ok().as_ref(),
            || rustix::fs::fstatvfs(fd).ok().map(|vfs| vfs.f_fsid),
            dev,
            disks,
        )
    }

    /// The filesystem of what is at `path`, its path followed, the root of
    /// a mount of the device `dev`, with the identity told of it, from
    /// `disks` if need be.
    fn at(path: &Path, dev: u64, disks: &DiskUuids) -> Self {
        Self::told(
            rustix::fs::statfs(path).ok().as_ref(),
            || rustix::fs::statvfs(path).ok().map(|vfs| vfs.f_fsid),
            dev,
            disks,
        )
    }

    /// What a look at a filesystem tells, with `fsid` its `f_fsid` (a look
    /// made only where one can be an identity); a look that failed tells
    /// nothing: a change time is evidence then, and the identity unknown.
    fn told(
        filesystem: Option<&rustix::fs::StatFs>,
        fsid: impl FnOnce() -> Option<u64>,
        dev: u64,
        disks: &DiskUuids,
    ) -> Self {
        let Some(filesystem) = filesystem else {
            return Self::default();
        };
        Self {
            no_ctime: keeps_no_ctime(filesystem),
            attrs_ctime: attrs_ctime(filesystem),
            id: own_fsid(fsid, dev).or_else(|| disks.of(dev)),
        }
    }
}

#[cfg(target_os = "linux")]
fn attrs_ctime(filesystem: &rustix::fs::StatFs) -> bool {
    // Only known local filesystems; a network or userspace server can return
    // stale change times even when it supplies them for content caching. Nor
    // ZFS: on FreeBSD a change of attributes does not show there.
    matches!(
        filesystem.f_type,
        0xef53 | 0x5846_5342 | 0x9123_683e | 0x0102_1994 | 0x794c_7630 | 0xf2f5_2010
    )
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn attrs_ctime(filesystem: &rustix::fs::StatFs) -> bool {
    let name = filesystem.f_fstypename.map(i8::cast_unsigned);
    name.split(|&byte| byte == 0)
        .next()
        .is_some_and(is_attrs_ctime_name)
}

/// ZFS on FreeBSD is none of them: setting or removing an attribute there
/// leaves the change time of the file as it was (seen on 14.4).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn is_attrs_ctime_name(name: &[u8]) -> bool {
    matches!(name, b"apfs" | b"hfs" | b"ufs")
}

/// The `f_fsid` that `fsid` looks at, of a filesystem mounted from the
/// device `dev`, when it is one of its own (see [`fsid_identity`]).
#[cfg(target_os = "linux")]
fn own_fsid(fsid: impl FnOnce() -> Option<u64>, dev: u64) -> Option<u64> {
    fsid().and_then(|fsid| fsid_identity(fsid, dev))
}

/// None is taken on this system, nor looked at (see [`Volume::id`]).
#[cfg(not(target_os = "linux"))]
fn own_fsid(_fsid: impl FnOnce() -> Option<u64>, _dev: u64) -> Option<u64> {
    None
}

/// The `f_fsid` of a filesystem mounted from the device `dev`, when it is an
/// identity: not zero (none given), and not the number of the device in
/// either of the kernel's encodings (`huge_encode_dev`, `old_encode_dev`),
/// which FAT, exFAT, XFS and others give. Another volume in the same port
/// has the same device number, and the device is compared anyway.
#[cfg(target_os = "linux")]
fn fsid_identity(fsid: u64, dev: u64) -> Option<u64> {
    let (major, minor) = (
        u64::from(rustix::fs::major(dev)),
        u64::from(rustix::fs::minor(dev)),
    );
    let huge = ((minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)) & u64::from(u32::MAX);
    let old = ((major << 8) | minor) & u64::from(u16::MAX);
    (fsid != 0 && fsid != dev && fsid != huge && fsid != old).then_some(fsid)
}

/// The identities of the block devices whose filesystem udev names in
/// `/dev/disk/by-uuid` (its UUID or serial, read from the filesystem
/// itself), by device: read once, when the first volume without an
/// `f_fsid` of its own needs one, whatever the number of mount points.
#[derive(Debug, Default)]
pub(crate) struct DiskUuids(OnceLock<HashMap<u64, Option<u64>>>);

impl DiskUuids {
    /// The identity of the filesystem on the device `dev`; `None` when it
    /// cannot be told: no link leads to it, or more than one does.
    fn of(&self, dev: u64) -> Option<u64> {
        // A filesystem without a block device (major 0) has no link there:
        // nothing is read for it.
        #[cfg(target_os = "linux")]
        if rustix::fs::major(dev) == 0 {
            return None;
        }
        self.0.get_or_init(disk_uuids).get(&dev).copied().flatten()
    }
}

/// What `/dev/disk/by-uuid` tells, by device: the name of the one link to
/// it, made a number, or `None` when there is more than one. The way to it
/// is opened one name at a time without a link, each directory root's and
/// written by root alone; a link there leads to a device node in `/dev`.
/// Nothing is told when it is not there or cannot be listed to its end.
#[cfg(target_os = "linux")]
fn disk_uuids() -> HashMap<u64, Option<u64>> {
    let mut uuids = HashMap::new();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(mut directory) = openat(CWD, "/", flags, Mode::empty()) else {
        return uuids;
    };
    for name in ["dev", "disk", "by-uuid"] {
        let Ok(next) = openat(&directory, name, flags, Mode::empty()) else {
            return uuids;
        };
        let held = fstat(&next).is_ok_and(|stat| stat.st_uid == 0 && stat.st_mode & 0o022 == 0);
        if !held {
            return uuids;
        }
        directory = next;
    }
    let (entries, incomplete) = listing(&directory);
    if incomplete.is_some() {
        return uuids;
    }
    for (name, _) in entries {
        let Ok(target) = statat(&directory, name.as_os_str(), AtFlags::empty()) else {
            continue;
        };
        if FileType::from_raw_mode(target.st_mode) == FileType::BlockDevice {
            uuids
                .entry(target.st_rdev)
                .and_modify(|id| *id = None)
                .or_insert_with(|| uuid_identity(&name));
        }
    }
    uuids
}

/// None is kept on this system (see [`Volume::id`]).
#[cfg(not(target_os = "linux"))]
fn disk_uuids() -> HashMap<u64, Option<u64>> {
    HashMap::new()
}

/// The identity of a filesystem named `uuid` in `/dev/disk/by-uuid`.
#[cfg(target_os = "linux")]
fn uuid_identity(uuid: &OsStr) -> Option<u64> {
    let key = blake3::derive_key("backup volume identity by uuid", uuid.as_bytes());
    key.first_chunk::<8>()
        .map(|bytes| u64::from_le_bytes(*bytes))
}

/// Whether the filesystem `statfs` tells of keeps no change time: FAT
/// (`MSDOS_SUPER_MAGIC`) and exFAT, by their magic numbers.
#[cfg(target_os = "linux")]
fn keeps_no_ctime(filesystem: &rustix::fs::StatFs) -> bool {
    #[allow(
        clippy::cast_lossless,
        clippy::cast_possible_wrap,
        clippy::unnecessary_cast
    )]
    is_fat_magic(filesystem.f_type as i64)
}

/// Whether `f_type` is the magic number of FAT or exFAT.
#[cfg(target_os = "linux")]
const fn is_fat_magic(f_type: i64) -> bool {
    const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
    const EXFAT_SUPER_MAGIC: i64 = 0x2011_BAB0;
    matches!(f_type, MSDOS_SUPER_MAGIC | EXFAT_SUPER_MAGIC)
}

/// Whether the filesystem `statfs` tells of keeps no change time: FAT
/// and exFAT, by the name of their type.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn keeps_no_ctime(filesystem: &rustix::fs::StatFs) -> bool {
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    let name: Vec<u8> = filesystem
        .f_fstypename
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    is_fat_name(&name)
}

/// Whether `name` is the name of the type of FAT or exFAT (`msdos` on
/// macOS, `msdosfs` on FreeBSD).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn is_fat_name(name: &[u8]) -> bool {
    matches!(name, b"msdos" | b"msdosfs" | b"exfat")
}

/// Whether the filesystem `statfs` tells of keeps no change time: not
/// told on this system.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
fn keeps_no_ctime(_filesystem: &rustix::fs::StatFs) -> bool {
    false
}

/// What a walk knows of the mount points.
#[derive(Clone, Debug, Default)]
pub(crate) struct Mounts {
    /// The mount points of the version before, with the device and the
    /// file number of the root of what was mounted on each.
    pub before: HashMap<PathBuf, (u64, u64)>,
    /// Those of them that are known to be gone for good: the directories
    /// they were mounted on are walked as they are.
    pub accepted: HashSet<PathBuf>,
    /// The mount the root was on when the volumes it is on were looked at
    /// ([`mount_identity`]): a root on another one by the walk is not the
    /// root they told of (a volume was unmounted or mounted in between).
    pub root_mount: Option<MountIdentity>,
    /// The identities of the block devices, read once for the run (see
    /// [`Volume::id`]).
    pub disks: Arc<DiskUuids>,
}

impl Mounts {
    /// Whether `path` is a mount point of the version before that is not
    /// let go.
    pub(super) fn held(&self, path: &Path) -> bool {
        self.before.contains_key(path) && !self.accepted.contains(path)
    }
}

const MISSING_HERE: &str = "a volume was mounted here and is not now;";
const MISSING_BELOW: &str = "a volume was mounted below it and is not now;";
const MISSING_AT: &str = "it is on the volume mounted at ";
const NOT_MOUNTED_NOW: &str = ", which is not mounted now;";

/// The mount-related reasons stored in `UnreadRoots`, including those
/// on disk. The root can live below the mount point.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum MissingMount {
    Here,
    Below,
    AboveSource,
}

#[cfg(test)]
pub(crate) fn recorded_missing_mount(reason: &str) -> Option<MissingMount> {
    if reason.starts_with(MISSING_HERE) {
        Some(MissingMount::Here)
    } else if reason.starts_with(MISSING_BELOW) {
        Some(MissingMount::Below)
    } else if reason.starts_with(MISSING_AT) && reason.contains(NOT_MOUNTED_NOW) {
        Some(MissingMount::AboveSource)
    } else {
        None
    }
}

impl MissingMount {
    /// Keep the spelling of catalog reasons readable by earlier releases.
    pub(crate) fn reason(self, path: &Path) -> String {
        let path = escaped_path(path);
        let why = match self {
            Self::Here => MISSING_HERE.to_owned(),
            Self::Below => MISSING_BELOW.to_owned(),
            Self::AboveSource => format!("{MISSING_AT}{path}{NOT_MOUNTED_NOW}"),
        };
        format!("{why} if it is gone for good, run with --accept-unmounted {path}")
    }
}

/// The mount points held at or above `path` that are gone now, with what
/// was on record of each, the outermost first: nothing is mounted on one,
/// and it is not the directory that was there (or it is not there at all).
pub(crate) fn unmounted_above(mounts: &Mounts, path: &Path) -> Vec<(PathBuf, u64, u64)> {
    let mut gone: Vec<(PathBuf, u64, u64)> = mounts
        .before
        .iter()
        .filter(|(mount, _)| path.starts_with(mount) && mounts.held(mount))
        // One that cannot be told is taken for gone: what was on it is
        // carried.
        .filter(|(mount, recorded)| volume_gone(mount, **recorded).unwrap_or(true))
        .map(|(mount, &(dev, ino))| (mount.clone(), dev, ino))
        .collect();
    gone.sort_by_key(|(mount, ..)| mount.components().count());
    gone
}

/// Open the directory at the absolute `path` one name at a time from the
/// root, never through a link: what is opened is the directory the path
/// names, reached the way it reads.
///
/// The directories on the way, `/` included, are only gone through (a
/// search-only descriptor, where the system has one), so one that can be
/// gone through and not listed is no obstacle. The last one is opened to be
/// listed; unless `must_list`, one that cannot be listed is opened to be
/// gone through only.
pub(crate) fn open_plainly(path: &Path, must_list: bool) -> std::io::Result<OwnedFd> {
    use std::path::Component;
    let plain = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let not_plain = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a plain absolute path",
        )
    };
    if !path.has_root() {
        return Err(not_plain());
    }
    let names: Vec<&OsStr> = path
        .components()
        .filter(|component| *component != Component::RootDir)
        .map(|component| match component {
            Component::Normal(name) => Ok(name),
            _ => Err(not_plain()),
        })
        .collect::<std::io::Result<_>>()?;
    let open_last = |at: BorrowedFd<'_>, name: &OsStr| -> std::io::Result<OwnedFd> {
        match openat(at, name, OFlags::RDONLY | plain, Mode::empty()) {
            Err(Errno::ACCESS) if !must_list => {
                Ok(openat(at, name, search_only() | plain, Mode::empty())?)
            }
            opened => Ok(opened?),
        }
    };
    let Some((last, way)) = names.split_last() else {
        return open_last(CWD, OsStr::new("/"));
    };
    let mut at = openat(CWD, "/", search_only() | plain, Mode::empty())?;
    for name in way {
        at = openat(&at, *name, search_only() | plain, Mode::empty())?;
    }
    open_last(at.as_fd(), last)
}

/// The flags of a descriptor that a directory is only gone through with.
pub(crate) fn search_only() -> OFlags {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    return OFlags::PATH;
    #[cfg(target_os = "macos")]
    #[allow(clippy::cast_sign_loss)]
    return OFlags::from_bits_retain(libc::O_SEARCH as u32);
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
    return OFlags::RDONLY;
}

/// What tells a directory, and the mount it is on, from another: its device
/// and file number, and the mount's own number where the system gives one
/// (two mounts of one device, a bind mount, are told apart by it alone).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MountIdentity {
    dev: u64,
    ino: u64,
    mount: Option<u64>,
}

impl MountIdentity {
    pub(crate) fn of(fd: impl AsFd) -> std::io::Result<Self> {
        let fd = fd.as_fd();
        Ok(mount_identity_of(fd, &fstat(fd)?))
    }

    /// Whether the open `fd` is on this mount, as far as both tell; not
    /// when `fd` cannot be looked at.
    pub(crate) fn is_that_of(self, fd: &OwnedFd) -> bool {
        Self::of(fd).is_ok_and(|other| self.same_as(other))
    }

    pub(crate) fn same_mount(self, other: Self) -> bool {
        self.dev == other.dev && self.mount == other.mount
    }

    /// Whether `other` is the same directory on the same mount. Where one
    /// look gave the mount's number and the other did not, that is not
    /// told: not the same.
    fn same_as(self, other: Self) -> bool {
        self == other
    }
}

/// The mount the entry at `path` is on, its path followed; `None` when it
/// cannot be looked at.
/// A directory to be mounted on as it is opened is mounted on by this look.
pub(crate) fn mount_identity(path: &Path) -> Option<MountIdentity> {
    let flags = search_only() | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let fd = openat(CWD, path, flags, Mode::empty()).ok()?;
    let stat = fstat(&fd).ok()?;
    Some(mount_identity_of(fd.as_fd(), &stat))
}

/// The mount of the open `fd`, whose `fstat` is `stat`.
fn mount_identity_of(fd: BorrowedFd<'_>, stat: &Stat) -> MountIdentity {
    MountIdentity {
        dev: device_of(stat),
        ino: file_number_of(stat),
        mount: mount_number(fd),
    }
}

/// The number of the mount `fd` is on, where the system gives one.
#[cfg(target_os = "linux")]
fn mount_number(fd: BorrowedFd<'_>) -> Option<u64> {
    use rustix::fs::{StatxFlags, statx};
    let stat = statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).ok()?;
    StatxFlags::from_bits_retain(stat.stx_mask)
        .contains(StatxFlags::MNT_ID)
        .then_some(stat.stx_mnt_id)
}

/// The number of the mount `fd` is on: not given here.
#[cfg(not(target_os = "linux"))]
fn mount_number(_fd: BorrowedFd<'_>) -> Option<u64> {
    None
}

/// Whether the volume on record at the mount point `mount`, whose root had
/// the device and file number `recorded`, is gone now: nothing is there, or
/// something other than a directory, or a directory that is neither that
/// root nor the root of a mount. `None` when that cannot be told.
pub(crate) fn volume_gone(mount: &Path, recorded: (u64, u64)) -> Option<bool> {
    let stat = match statat(CWD, mount, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT | Errno::NOTDIR) => return Some(true),
        Err(_) => return None,
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Some(true);
    }
    // The root on record, mounted or the directory mounted on itself.
    if recorded == (device_of(&stat), file_number_of(&stat)) {
        return Some(false);
    }
    let mounted = match mount_root_at(mount).ok()? {
        Some(mounted) => mounted,
        // Not told: another device than its parent's is a mount.
        None => match mount.parent() {
            None => true,
            Some(parent) => {
                device_of(&statat(CWD, parent, AtFlags::empty()).ok()?) != device_of(&stat)
            }
        },
    };
    Some(!mounted)
}

/// The nearest mount point at or above the directory `path` (or the
/// nearest directory above it that is there), with the device and the file
/// number of its root and its filesystem (its identity too, see
/// [`Volume::id`]): what a source there is on.
pub(crate) fn volume_of(path: &Path, mounts: &Mounts) -> Option<(PathBuf, u64, u64, Volume)> {
    for at in path.ancestors() {
        let Ok(stat) = statat(CWD, at, AtFlags::empty()) else {
            continue;
        };
        // One that cannot be told is taken for the volume: recorded as a
        // mount point, it is still the same directory next time.
        let mounted = mount_root_at(at).map_or(true, |told| {
            told.unwrap_or_else(|| {
                at.parent().is_none_or(|parent| {
                    statat(CWD, parent, AtFlags::empty())
                        .is_ok_and(|above| device_of(&above) != device_of(&stat))
                })
            })
        });
        if mounted {
            return Some((
                at.to_path_buf(),
                device_of(&stat),
                file_number_of(&stat),
                Volume::at(at, device_of(&stat), &mounts.disks),
            ));
        }
    }
    None
}

/// Names and directory identities of this backup's attached disk namespaces.
/// The paths are known even when a disk is absent. The identities also tell
/// a namespace reached by another mount or by a name changed during the run.
#[derive(Default)]
pub(super) struct DiskNamespaces {
    paths: HashSet<PathBuf>,
    identities: HashSet<(u64, u64)>,
}

impl DiskNamespaces {
    pub(super) fn configured(catalog: &SqliteCatalog) -> anyhow::Result<Self> {
        let namespace = Namespace::of(&catalog.public_key()?);
        let mut excluded = Self::default();
        for dest in catalog.destinations()? {
            let base = Path::new(&dest.target);
            if dest.kind != DestinationKind::Filesystem
                || !base.is_absolute()
                || crate::storage::refused_by_record(dest.kind, &dest.target).is_some()
            {
                continue;
            }
            let path = base.join(namespace.as_str());
            if let Some(identity) = Self::identity(&path) {
                excluded.add_identity(identity);
            }
            excluded.paths.insert(path);
            if let Ok(real) = std::fs::canonicalize(base) {
                excluded.paths.insert(real.join(namespace.as_str()));
            }
        }
        Ok(excluded)
    }

    pub(super) fn add_identity(&mut self, identity: (u64, u64)) {
        self.identities.insert(identity);
    }

    fn has_identity(&self, identity: (u64, u64)) -> bool {
        self.identities.contains(&identity)
    }

    fn identity(path: &Path) -> Option<(u64, u64)> {
        let stat = rustix::fs::lstat(path).ok()?;
        (FileType::from_raw_mode(stat.st_mode) == FileType::Directory)
            .then(|| directory_identity(&stat))
    }

    /// For a path looked up independently of a walk, check its ancestors too.
    pub(super) fn containing<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        if !path.is_absolute() || (self.paths.is_empty() && self.identities.is_empty()) {
            return None;
        }
        path.ancestors().find(|at| {
            self.paths.contains(*at)
                || (!self.identities.is_empty()
                    && Self::identity(at).is_some_and(|id| self.identities.contains(&id)))
        })
    }
}

#[derive(Default)]
pub(super) struct WalkExclusions<'a> {
    /// Other source roots get their own walk and ignore rules.
    pub(super) sources: Option<&'a HashSet<&'a Path>>,
    pub(super) destinations: Option<&'a DiskNamespaces>,
    pub(super) live_scratch: Option<(u64, u64)>,
}

impl WalkExclusions<'_> {
    fn separate_source(&self, path: &Path) -> bool {
        self.sources.is_some_and(|sources| sources.contains(path))
    }

    fn destination_path(&self, path: &Path) -> bool {
        self.destinations
            .is_some_and(|destinations| destinations.paths.contains(path))
    }

    fn destination_identity(&self, identity: (u64, u64)) -> bool {
        self.destinations
            .is_some_and(|destinations| destinations.has_identity(identity))
    }
}

/// Walk the directory `root`, which is the canonical path of a directory,
/// with the ignore rules in its tree. Every entry comes
/// after the directory it is in, the directory walked first. A mount point
/// of the version before that nothing is mounted on now is not gone into,
/// unless it is `accepted`: what was below it is carried. The live scan
/// scratch directory is left out silently wherever it is reached.
pub(super) fn walk<'a>(
    root: &Path,
    rules: IgnoreRules,
    mounts: Mounts,
    skip: &'a (dyn Fn(&Path) -> Option<&'static str> + Sync),
    excluded: WalkExclusions<'a>,
) -> Walk<'a> {
    // The way to each mount point held below the root: the names on it
    // under each directory, and every path on it, the mount point included.
    let mut on_the_way: HashMap<PathBuf, HashSet<OsString>> = HashMap::new();
    let mut guarded = HashSet::new();
    for mount in mounts
        .before
        .keys()
        .filter(|mount| mount.starts_with(root) && mounts.held(mount))
    {
        if mount
            .ancestors()
            .take_while(|at| *at != root)
            .any(|at| excluded.separate_source(at))
        {
            continue;
        }
        let mut at = mount.as_path();
        while let (Some(parent), Some(name)) = (at.parent(), at.file_name()) {
            if !parent.starts_with(root) {
                break;
            }
            on_the_way
                .entry(parent.to_path_buf())
                .or_default()
                .insert(name.to_os_string());
            guarded.insert(at.to_path_buf());
            at = parent;
        }
    }
    let mut walk = Walk {
        rules,
        mounts,
        skip,
        excluded,
        on_the_way,
        guarded,
        stack: Vec::new(),
        out: VecDeque::new(),
    };
    walk.start(root);
    walk
}

/// A walk in progress (see [`walk`]).
pub(crate) struct Walk<'a> {
    skip: &'a (dyn Fn(&Path) -> Option<&'static str> + Sync),
    excluded: WalkExclusions<'a>,
    rules: IgnoreRules,
    mounts: Mounts,
    /// Below each directory, the names on the way to a mount point held.
    on_the_way: HashMap<PathBuf, HashSet<OsString>>,
    /// The paths on the way to a mount point held, the mount points
    /// included.
    guarded: HashSet<PathBuf>,
    /// The directories being gone through, the deepest last.
    stack: Vec<Frame>,
    /// What is found and not yet given.
    out: VecDeque<Walked>,
}

/// A directory being gone through: the descriptor its entries are opened
/// from, its rules, and what is left of its listing.
struct Frame {
    fd: Arc<OwnedFd>,
    /// The device it is on.
    dev: u64,
    path: PathBuf,
    rules: Arc<Chain>,
    entries: std::vec::IntoIter<(OsString, FileType)>,
    tag: Option<Box<CacheTag>>,
}

/// The rules that apply in a directory: its own, then those of the
/// directories above it.
#[derive(Default)]
struct Chain {
    above: Option<Arc<Chain>>,
    backup: Option<Gitignore>,
    git: Option<Gitignore>,
}

impl Chain {
    /// Whether the entry at `path` is left out: by the nearest
    /// `.backupignore` rule that names it, or else by the nearest
    /// `.gitignore` rule.
    fn excludes(&self, path: &Path, is_dir: bool) -> bool {
        let (mut backup, mut git) = (None, None);
        let mut chain = Some(self);
        while let Some(at) = chain {
            if backup.is_none()
                && let Some(rules) = &at.backup
            {
                let found = rules.matched(path, is_dir);
                if !found.is_none() {
                    backup = Some(found.is_ignore());
                }
            }
            if git.is_none()
                && let Some(rules) = &at.git
            {
                let found = rules.matched(path, is_dir);
                if !found.is_none() {
                    git = Some(found.is_ignore());
                }
            }
            chain = at.above.as_deref();
        }
        backup.or(git).unwrap_or(false)
    }
}

impl Iterator for Walk<'_> {
    type Item = Walked;

    fn next(&mut self) -> Option<Walked> {
        loop {
            if let Some(found) = self.out.pop_front() {
                return Some(found);
            }
            let frame = self.stack.last_mut()?;
            let Some((name, listed)) = frame.entries.next() else {
                self.stack.pop();
                continue;
            };
            self.step(&name, listed);
        }
    }
}

impl Walk<'_> {
    /// A nested source starts fresh. Outermost sources inherit rules above them.
    fn start(&mut self, root: &Path) {
        if self.excluded.destination_path(root) {
            return self.exclude_destination(root);
        }
        // Reached the way its path reads, never through a link put on the
        // way since it was added.
        let (fd, stat) = match open_plainly(root, true)
            .and_then(|fd| Ok((EntryStat::held(fd.as_fd())?, fd)))
        {
            Ok((stat, fd)) if stat.kind == FileType::Directory => (fd, stat),
            Ok(_) => return self.unread(root, true, "it is not a directory".to_string()),
            Err(err) => {
                let reason = if matches!(err.raw_os_error(), Some(code) if code == Errno::LOOP.raw_os_error() || code == Errno::NOTDIR.raw_os_error() || code == Errno::MLINK.raw_os_error())
                {
                    "something on the way to it is no directory now (a link, for one); add \
                     the source again with `edit` if it moved"
                        .to_string()
                } else {
                    err.to_string()
                };
                return self.unread_directory(
                    root,
                    UnreadReason::Failed(err.raw_os_error().unwrap_or_default(), reason),
                );
            }
        };
        if self
            .excluded
            .destination_identity((stat.observed.signature.dev, stat.observed.signature.ino))
        {
            return self.exclude_destination(root);
        }
        // The root of a filesystem is a mount point whatever it is on; a
        // directory above that cannot be looked at tells nothing.
        let above = root.parent().map(|parent| {
            statat(CWD, parent, AtFlags::empty())
                .map_or(stat.observed.signature.dev, |above| device_of(&above))
        });
        if self.mounts.root_mount.is_some_and(|expected| {
            !expected.same_as(MountIdentity {
                dev: stat.observed.signature.dev,
                ino: stat.observed.signature.ino,
                mount: stat.mount_id,
            })
        }) {
            let reason = "the volume it is on changed as it was walked".to_string();
            return self.unread(root, true, reason);
        }
        let chain = self.parent_rules(root);
        self.enter((fd, stat), root, above, chain);
    }

    fn parent_rules(&mut self, root: &Path) -> Arc<Chain> {
        let mut chain: Arc<Chain> = Arc::default();
        let parents = root.ancestors().skip(1);
        if !(self.rules.backupignore || self.rules.gitignore)
            || parents.clone().any(|at| self.excluded.separate_source(at))
        {
            return chain;
        }
        // A directory above the source might allow traversal without listing.
        let parents: Vec<_> = parents.collect();
        for directory in parents.into_iter().rev() {
            match self.chain_of(CWD, directory, true, chain.clone()) {
                Ok(next) => chain = next,
                Err(reason) => {
                    // Carry anything these unreadable rules may have left out.
                    self.unread_directory(root, reason);
                    break;
                }
            }
        }
        chain
    }

    fn exclude_destination(&mut self, path: &Path) {
        self.out
            .push_back(Walked::DestinationExcluded(path.to_path_buf()));
    }

    /// Tell `path` as unread.
    fn unread(&mut self, path: &Path, subtree: bool, reason: String) {
        self.out.push_back(Walked::Unread {
            path: path.to_path_buf(),
            subtree,
            reason: UnreadReason::Other(reason),
        });
    }

    fn unread_directory(&mut self, path: &Path, reason: UnreadReason) {
        self.out.push_back(Walked::Unread {
            path: path.to_path_buf(),
            subtree: true,
            reason,
        });
    }

    /// Go into the directory `path`, `opened` (see [`open_checked`]), in a
    /// directory on the device `parent` (`None`: none is known): tell
    /// whether it is a mount point, read its rules and its listing.
    /// Whatever fails leaves it, and all below it, unread.
    fn enter(
        &mut self,
        (fd, stat): (OwnedFd, EntryStat),
        path: &Path,
        parent: Option<u64>,
        above: Arc<Chain>,
    ) {
        let (dev, ino) = (stat.observed.signature.dev, stat.observed.signature.ino);
        if self.excluded.destination_identity((dev, ino)) {
            return self.exclude_destination(path);
        }
        if self.excluded.live_scratch == Some((dev, ino)) {
            return;
        }
        let mounted = stat.is_mount_root(&fd, path).unwrap_or(parent != Some(dev));
        if !mounted && self.mounts.held(path) && self.mounts.before.get(path) != Some(&(dev, ino)) {
            // What is there is the directory it was mounted on (not the
            // directory itself, mounted on itself): neither it nor what was
            // below it is told by it, and the entry on record is carried.
            return self.unread_directory(path, UnreadReason::MissingMount(MissingMount::Here, 0));
        }
        // What was opened is the directory listed: it is told as it is.
        let fd = Arc::new(fd);
        self.out.push_back(Walked::Directory {
            held: Listed {
                path: path.to_path_buf(),
                directory: fd.clone(),
                tag: None,
            },
            observed: stat.observed,
        });
        if mounted {
            self.out.push_back(Walked::Mount {
                path: path.to_path_buf(),
                dev,
                ino,
                volume: Volume::of(fd.as_fd(), dev, &self.mounts.disks),
            });
        } else if let Some(parent) = parent.filter(|parent| *parent != dev) {
            self.out.push_back(Walked::Within { dev, parent });
        }
        let mut tag = None;
        let listed = (self.rules.exclude_caches && path_fits(&path.join(CACHE_TAG))).then(|| {
            let mut checked = false;
            listing_before(&fd, |name, kind| {
                if checked
                    || name != CACHE_TAG
                    || !matches!(kind, FileType::RegularFile | FileType::Unknown)
                {
                    return false;
                }
                checked = true;
                tag = self.probe_cache_tag(path, &fd);
                tag.as_ref().is_some_and(CacheTag::is_valid)
            })
        });
        let tag = match tag {
            Some(tag) if tag.is_valid() => {
                self.out
                    .push_back(Walked::CacheExcluded(path.to_path_buf()));
                self.out.push_back(Walked::File(Listed {
                    path: path.join(CACHE_TAG),
                    directory: fd,
                    tag: Some(Box::new(tag)),
                }));
                return;
            }
            tag => tag.map(Box::new),
        };
        let rules = match self.chain_of(fd.as_fd(), path, false, above) {
            Ok(rules) => rules,
            Err(reason) => {
                // Its rules cannot be told: nothing below it is matched
                // against a part of them.
                let detail = format!("its ignore rules: {}", reason.recorded(path));
                return self.unread_directory(path, UnreadReason::Failed(reason.code(), detail));
            }
        };
        let (entries, incomplete) = listed.unwrap_or_else(|| listing(&fd));
        if let Some(reason) = incomplete {
            self.unread_directory(path, UnreadReason::errno(reason));
        } else {
            // The way to a mount point gone with what was mounted on it
            // (some systems remove a mount point once nothing is mounted
            // there): what was below is carried from where the way ends.
            let gone: Vec<PathBuf> = self
                .on_the_way
                .get(path)
                .into_iter()
                .flatten()
                .filter(|name| !entries.iter().any(|(listed, _)| listed == *name))
                .map(|name| path.join(name))
                .filter(|gone| (self.skip)(gone).is_none() && !rules.excludes(gone, true))
                .collect();
            for gone in gone {
                self.unread_directory(&gone, UnreadReason::MissingMount(MissingMount::Below, 0));
            }
        }
        self.stack.push(Frame {
            fd,
            dev,
            path: path.to_path_buf(),
            rules,
            entries: entries.into_iter(),
            tag,
        });
    }

    fn probe_cache_tag(&mut self, directory: &Path, fd: &OwnedFd) -> Option<CacheTag> {
        let path = directory.join(CACHE_TAG);
        if self.excluded.separate_source(&path)
            || (self.skip)(&path).is_some()
            || self.guarded.contains(&path)
        {
            return None;
        }
        match read_cache_tag(fd.as_fd(), || Ok(())) {
            Ok(tag) => tag,
            Err(err) => {
                self.out.push_back(Walked::CacheTagWarning(format!(
                    "Cannot check cache tag {} ({err}). Walking the directory as usual.",
                    escaped_path(&path)
                )));
                None
            }
        }
    }

    /// The entry `name` of the directory on top of the stack, listed as
    /// `listed`.
    fn step(&mut self, name: &OsStr, listed: FileType) {
        let Some(frame) = self.stack.last_mut() else {
            return;
        };
        let path = frame.path.join(name);
        #[cfg(test)]
        let _ = BEFORE_ENTRY.try_with(|before| before(&path));
        if self.excluded.destination_path(&path) {
            return self.exclude_destination(&path);
        }
        if self.excluded.separate_source(&path) {
            return;
        }
        if let Some(reason) = (self.skip)(&path) {
            // A reserved name is usually reported without looking at what it
            // names. With live scratch, check directories before reporting them.
            if let Some(identity) = self.excluded.live_scratch
                && matches!(listed, FileType::Directory | FileType::Unknown)
                && statat(frame.fd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
                    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                        && directory_identity(&stat) == identity
                })
            {
                return;
            }
            self.out.push_back(Walked::Skipped { path, reason });
            return;
        }
        // A directory is looked at whatever the listing says, for what it
        // is opened as is checked against it.
        let stat = if listed == FileType::Directory || listed == FileType::Unknown {
            match statat(frame.fd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => Some(stat),
                Err(err) => {
                    let reason = if err == Errno::NOENT {
                        if self.guarded.contains(&path) && !frame.rules.excludes(&path, true) {
                            UnreadReason::MissingMount(MissingMount::Below, libc::ENOENT)
                        } else {
                            UnreadReason::Vanished
                        }
                    } else {
                        UnreadReason::errno(err)
                    };
                    // It may be a directory: what is below it too.
                    return self.unread_directory(&path, reason);
                }
            }
        } else {
            None
        };
        let kind = stat.map_or(listed, |stat| FileType::from_raw_mode(stat.st_mode));
        let is_dir = kind == FileType::Directory;
        if is_dir
            && stat.is_some_and(|stat| {
                self.excluded
                    .destination_identity(directory_identity(&stat))
            })
        {
            return self.exclude_destination(&path);
        }
        // On the way to a mount point, and no directory any more: what
        // took its name tells nothing of what was below.
        if !is_dir && self.guarded.contains(&path) && !frame.rules.excludes(&path, true) {
            return self
                .unread_directory(&path, UnreadReason::MissingMount(MissingMount::Below, 0));
        }
        if frame.rules.excludes(&path, is_dir) {
            return;
        }
        if !path_fits(&path) {
            return self.unread(
                &path,
                true,
                "path exceeds the catalog byte limit".to_owned(),
            );
        }
        match (kind, stat) {
            (FileType::RegularFile, _) => {
                let directory = frame.fd.clone();
                let tag = if frame.tag.is_some() && name == CACHE_TAG {
                    frame.tag.take()
                } else {
                    None
                };
                self.out.push_back(Walked::File(Listed {
                    path,
                    directory,
                    tag,
                }));
            }
            (FileType::Directory, Some(stat)) => self.enter_listed(name, &path, &stat),
            _ => {
                let directory = frame.fd.clone();
                self.out.push_back(Walked::Other(Listed {
                    path,
                    directory,
                    tag: None,
                }));
            }
        }
    }

    fn enter_listed(&mut self, name: &OsStr, path: &Path, stat: &Stat) {
        let Some(frame) = self.stack.last() else {
            return;
        };
        match open_checked(frame.fd.as_fd(), Path::new(name), path, stat) {
            Ok(opened) => self.enter(opened, path, Some(frame.dev), frame.rules.clone()),
            Err(UnreadReason::Vanished) if self.guarded.contains(path) => {
                self.unread_directory(
                    path,
                    UnreadReason::MissingMount(MissingMount::Below, libc::ENOENT),
                );
            }
            Err(reason) => self.unread_directory(path, reason),
        }
    }

    /// The rules of the directory at `path`, over those `above`: its files
    /// of rules are opened from `at`, the directory itself.
    fn chain_of(
        &self,
        at: BorrowedFd<'_>,
        path: &Path,
        by_path: bool,
        above: Arc<Chain>,
    ) -> Result<Arc<Chain>, UnreadReason> {
        let read = |name: &str| {
            if by_path {
                rules_in(at, &path.join(name), path, name)
            } else {
                rules_in(at, Path::new(name), path, name)
            }
        };
        let backup = if self.rules.backupignore {
            read(BACKUP_IGNORE_FILE)?
        } else {
            None
        };
        let git = if self.rules.gitignore {
            read(".gitignore")?
        } else {
            None
        };
        if backup.is_none() && git.is_none() {
            return Ok(above);
        }
        Ok(Arc::new(Chain {
            above: Some(above),
            backup,
            git,
        }))
    }
}

/// Only a regular file can be a tag. Check the name before opening a file
/// for reading, and use the scanner's nonblocking, no-follow open.
fn path_fits(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().len() <= crate::db::sqlite::MAX_PATH_BYTES
}

fn read_cache_tag(
    directory: BorrowedFd<'_>,
    before_recheck: impl FnOnce() -> io::Result<()>,
) -> io::Result<Option<CacheTag>> {
    let name = OsStr::new(CACHE_TAG);
    let seen = match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
            Observed::of_stat(&stat)
        }
        Ok(_) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let replaced = || io::Error::other("it changed as it was checked");
    let mut file = open_plain_at(directory, name)?.ok_or_else(replaced)?;
    let observation = ReadObservation::before(&file)?;
    if observation.observed.signature != seen.signature
        || !observation.observed.attributes.same_access(seen.attributes)
    {
        return Err(replaced());
    }
    let mut prefix = Vec::with_capacity(CACHE_SIGNATURE.len());
    (&mut file)
        .take(CACHE_SIGNATURE.len() as u64)
        .read_to_end(&mut prefix)?;
    // Only a confirmed signature can leave out other files.
    if prefix == CACHE_SIGNATURE {
        before_recheck()?;
        if Observed::of_stat(&statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?) != seen {
            return Err(replaced());
        }
    }
    Ok(Some(CacheTag {
        file,
        observation,
        prefix,
    }))
}

pub(super) fn directory_identity(stat: &Stat) -> (u64, u64) {
    (device_of(stat), file_number_of(stat))
}

/// The device of what `stat` tells of, as the standard library gives it.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    clippy::unnecessary_cast
)]
fn device_of(stat: &Stat) -> u64 {
    stat.st_dev as u64
}

/// The file number of what `stat` tells of.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    clippy::unnecessary_cast
)]
fn file_number_of(stat: &Stat) -> u64 {
    stat.st_ino as u64
}

/// Whether the directory at `path` is the root of a mount (see
/// [`is_mount_root`]).
/// `Ok(None)`: the system does not tell; an error: the look failed.
#[cfg(target_os = "linux")]
fn mount_root_at(path: &Path) -> rustix::io::Result<Option<bool>> {
    use rustix::fs::{StatxAttributes, StatxFlags, statx};
    // A system without the call does not tell.
    let result = statx(CWD, path, AtFlags::empty(), StatxFlags::BASIC_STATS);
    let Some(stat) = crate::utils::stat::statx_if_available(&result)? else {
        return Ok(None);
    };
    Ok(stat
        .stx_attributes_mask
        .contains(StatxAttributes::MOUNT_ROOT)
        .then(|| stat.stx_attributes.contains(StatxAttributes::MOUNT_ROOT)))
}

/// Whether the directory at `path` is the root of a mount (see
/// [`is_mount_root`]).
/// An error: the look failed.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn mount_root_at(path: &Path) -> rustix::io::Result<Option<bool>> {
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
    let fd = match openat(CWD, path, OFlags::RDONLY | flags, Mode::empty()) {
        Err(Errno::ACCESS) => openat(CWD, path, search_only() | flags, Mode::empty())?,
        opened => opened?,
    };
    is_mount_root(&fd, path).ok_or(Errno::IO).map(Some)
}

/// Whether the directory at `path` is the root of a mount: not told here.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
fn mount_root_at(_path: &Path) -> rustix::io::Result<Option<bool>> {
    Ok(None)
}

/// Open the directory `name` (at `path`) in `parent`, never through a link
/// at its last component, and check that it is the directory that was
/// `seen` there (by device and file number), or else a volume mounted on it
/// as it was opened (an automount, which only an open sets off): the root of
/// a mount, on another device than the one seen, which its name leads to
/// once it is open. A directory moved into its place, or the one a volume
/// that was unmounted leaves, is not that.
fn open_checked(
    parent: BorrowedFd<'_>,
    name: &Path,
    path: &Path,
    seen: &Stat,
) -> Result<(OwnedFd, EntryStat), UnreadReason> {
    const REPLACED: &str = "it was replaced as it was listed";
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(parent, name, flags, Mode::empty()).map_err(|err| match err {
        // FreeBSD tells a link that is not followed by EMLINK.
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK => {
            UnreadReason::Failed(err.raw_os_error(), REPLACED.to_owned())
        }
        Errno::NOENT => UnreadReason::Vanished,
        err => UnreadReason::errno(err),
    })?;
    let opened = EntryStat::held(fd.as_fd()).map_err(UnreadReason::errno)?;
    let signature = opened.observed.signature;
    let same = |stat: &Stat| directory_identity(stat) == (signature.dev, signature.ino);
    let mounted = || {
        signature.dev != device_of(seen)
            && opened.is_mount_root(&fd, path) != Some(false)
            && statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|now| same(&now))
    };
    if same(seen) || mounted() {
        Ok((fd, opened))
    } else {
        Err(UnreadReason::Other(REPLACED.to_owned()))
    }
}

/// The most a file of rules may hold.
const RULES_MAX: u64 = 1 << 20;

/// Raise the soft limit of open descriptors to the hard one: a walk holds
/// one for each level of the directory it is in.
pub(crate) fn raise_descriptor_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    // What macOS takes at most, whatever its hard limit says.
    const OPEN_MAX: u64 = 10240;
    let limit = getrlimit(Resource::Nofile);
    let wanted = limit.maximum.unwrap_or(OPEN_MAX);
    // None: no limit.
    if limit.current.is_none_or(|current| current >= wanted) {
        return;
    }
    for wanted in [wanted, OPEN_MAX.min(wanted)] {
        let raised = rustix::process::Rlimit {
            current: Some(wanted),
            maximum: limit.maximum,
        };
        if setrlimit(Resource::Nofile, raised).is_ok() {
            return;
        }
    }
}

/// The rules of the file `name` of the directory at `path`, opened from `at`
/// as `named`, if there is one: a regular file, or a link to one (anything
/// else is not a file of rules). Why they cannot be told, if they cannot:
/// the file cannot be read, is a link to nothing, is longer than any file
/// of rules, or does not parse.
fn rules_in(
    at: BorrowedFd<'_>,
    named: &Path,
    path: &Path,
    name: &str,
) -> Result<Option<Gitignore>, UnreadReason> {
    let file = path.join(name);
    let trouble = |code, err: &dyn std::fmt::Display| {
        UnreadReason::Failed(code, format!("{}: {err}", escaped_path(&file)))
    };
    let is_rules = |stat: &Stat| FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
    match statat(at, named, AtFlags::empty()) {
        Ok(stat) if !is_rules(&stat) => return Ok(None),
        Ok(stat) if u64::try_from(stat.st_size).map_or(true, |size| size > RULES_MAX) => {
            return Err(trouble(0, &"it is longer than any file of rules"));
        }
        Ok(_) => {}
        Err(Errno::NOENT) => {
            // Absent, unless its name is there: a link to nothing.
            return match statat(at, named, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => Ok(None),
                Ok(_) => Err(trouble(libc::ENOENT, &"it leads to nothing")),
                Err(err) => Err(trouble(err.raw_os_error(), &err)),
            };
        }
        Err(err) => return Err(trouble(err.raw_os_error(), &err)),
    }
    // Never left waiting by what took its place since.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let opened =
        openat(at, named, flags, Mode::empty()).map_err(|err| trouble(err.raw_os_error(), &err))?;
    let stat = fstat(&opened).map_err(|err| trouble(err.raw_os_error(), &err))?;
    if !is_rules(&stat) {
        return Err(trouble(0, &"it was replaced as it was read"));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(opened)
        .take(RULES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| trouble(err.raw_os_error().unwrap_or_default(), &err))?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > RULES_MAX) {
        return Err(trouble(0, &"it is longer than any file of rules"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| trouble(0, &"it is not UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut builder = GitignoreBuilder::new(path);
    for line in text.lines() {
        builder
            .add_line(Some(file.clone()), line)
            .map_err(|err| trouble(0, &err))?;
    }
    builder.build().map(Some).map_err(|err| trouble(0, &err))
}

/// The entries of the directory `fd`, with the type the listing gives each
/// (`Unknown` where it gives none), and why the listing did not run to its
/// end, if it did not.
pub(crate) fn listing(fd: &OwnedFd) -> (Vec<(OsString, FileType)>, Option<Errno>) {
    listing_before(fd, |_, _| false)
}

fn listing_before(
    fd: &OwnedFd,
    mut stop_at: impl FnMut(&OsStr, FileType) -> bool,
) -> (Vec<(OsString, FileType)>, Option<Errno>) {
    let mut entries = Vec::new();
    let dir = match Dir::read_from(fd) {
        Ok(dir) => dir,
        Err(err) => return (entries, Some(err)),
    };
    for entry in dir {
        match entry {
            Ok(entry) => {
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                let (name, kind) = (OsStr::from_bytes(name), entry.file_type());
                if stop_at(name, kind) {
                    break;
                }
                entries.push((name.to_os_string(), kind));
            }
            Err(err) => return (entries, Some(err)),
        }
    }
    (entries, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::fs;

    #[test]
    fn recorded_mount_loss_reasons_are_recognized() {
        let path = Path::new("/vol");
        for (reason, kind) in [
            (MissingMount::Here.reason(path), MissingMount::Here),
            (MissingMount::Below.reason(path), MissingMount::Below),
            (
                MissingMount::AboveSource.reason(path),
                MissingMount::AboveSource,
            ),
            (
                "a volume was mounted here and is not now; if it is gone for good, run with \
                 --accept-unmounted /old/mount"
                    .into(),
                MissingMount::Here,
            ),
        ] {
            assert_eq!(recorded_missing_mount(&reason), Some(kind));
        }
        assert_eq!(
            recorded_missing_mount("Cannot read --accept-unmounted"),
            None
        );
        assert_eq!(
            recorded_missing_mount("the volume it is on changed as it was walked"),
            None
        );
    }

    fn found(root: &Path, rules: IgnoreRules) -> Vec<Walked> {
        let mut found: Vec<Walked> = walk(
            root,
            rules,
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        )
        .filter(|walked| !matches!(walked, Walked::Mount { .. }))
        .collect();
        found.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        found
    }

    #[test]
    fn descriptor_walk_stops_at_the_path_byte_limit() -> Result<()> {
        use crate::db::sqlite::MAX_PATH_BYTES;

        let tmp = crate::engine::testing::TempRoot::new()?;
        fs::write(tmp.path().join("a"), b"within the limit")?;
        fs::create_dir(tmp.path().join("bb"))?;
        fs::write(tmp.path().join("bb/never-visited"), b"outside the limit")?;
        let mut walker = walk(
            tmp.path(),
            IgnoreRules::none(),
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        );
        walker.out.clear();
        // Model a deep descriptor-relative walk without relying on the
        // filesystem's maximum depth or the test process's descriptor limit.
        let frame = walker
            .stack
            .last_mut()
            .ok_or_else(|| anyhow::anyhow!("Missing walk frame"))?;
        let path = deep_path(MAX_PATH_BYTES - 2);
        frame.path = path.clone();

        let entries: Vec<_> = walker.collect();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|entry| matches!(entry,
            Walked::File(listed) if listed.path == path.join("a")
                && listed.path.as_os_str().len() == MAX_PATH_BYTES)));
        assert!(entries.iter().any(|entry| matches!(entry,
            Walked::Unread { path: unread, subtree: true, reason: UnreadReason::Other(why) }
                if *unread == path.join("bb") && why.contains("byte limit"))));
        Ok(())
    }

    fn deep_path(len: usize) -> PathBuf {
        let mut path = PathBuf::from("/");
        while path.as_os_str().len() + 256 < len {
            path.push("x".repeat(255));
        }
        path.push("x".repeat(len - 1 - path.as_os_str().len()));
        path
    }

    #[test]
    fn an_oversized_cache_tag_cannot_exclude_representable_entries() -> Result<()> {
        use crate::db::sqlite::MAX_PATH_BYTES;

        let tmp = crate::engine::testing::TempRoot::new()?;
        fs::write(tmp.path().join("a"), b"keep this file")?;
        fs::write(tmp.path().join(CACHE_TAG), CACHE_SIGNATURE)?;
        let mut walker = walk(
            tmp.path(),
            IgnoreRules::none(),
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        );
        walker.stack.clear();
        walker.out.clear();
        walker.rules.exclude_caches = true;

        let fd = open_plainly(tmp.path(), true)?;
        let stat = EntryStat::held(fd.as_fd())?;
        let path = deep_path(MAX_PATH_BYTES - 2);
        walker.enter(
            (fd, stat),
            &path,
            Some(stat.observed.signature.dev),
            Arc::default(),
        );
        let entries: Vec<_> = walker.collect();
        assert!(entries.iter().any(|entry| matches!(entry,
            Walked::File(listed) if listed.path == path.join("a"))));
        assert!(entries.iter().any(|entry| matches!(entry,
            Walked::Unread { path: unread, .. } if *unread == path.join(CACHE_TAG))));
        assert!(
            entries
                .iter()
                .all(|entry| !matches!(entry, Walked::CacheExcluded(_)))
        );
        Ok(())
    }

    #[test]
    fn walking_slash_leaves_out_destination_paths_and_directory_identities() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let fixture = tmp.path();
        let named = fixture.join("named");
        let original = fixture.join("original");
        let alias = fixture.join("alias");
        for path in [&named, &original] {
            fs::create_dir(path)?;
            fs::write(path.join("pack"), b"excluded")?;
        }
        let mut destinations = DiskNamespaces::default();
        destinations.paths.extend([named.clone(), original.clone()]);
        destinations.add_identity(directory_identity(&rustix::fs::stat(&original)?));
        fs::rename(&original, &alias)?;
        fs::write(fixture.join("ordinary"), b"included")?;
        let symlink = fixture.join("link");
        std::os::unix::fs::symlink(&alias, &symlink)?;

        // Walk from the filesystem root, restricting visits to the fixture.
        let skip = |path: &Path| {
            (!fixture.starts_with(path) && !path.starts_with(fixture)).then_some("outside fixture")
        };
        let mut excluded = Vec::new();
        let mut files = Vec::new();
        let mut links = Vec::new();
        for event in walk(
            Path::new("/"),
            IgnoreRules::none(),
            Mounts::default(),
            &skip,
            WalkExclusions {
                destinations: Some(&destinations),
                ..WalkExclusions::default()
            },
        ) {
            match event {
                Walked::DestinationExcluded(path) => excluded.push(path),
                Walked::File(file) => files.push(file.path),
                Walked::Other(other) => links.push(other.path),
                Walked::Unread { path, reason, .. } => {
                    anyhow::bail!("{}: {}", escaped_path(&path), reason.recorded(&path));
                }
                _ => {}
            }
        }
        excluded.sort();
        assert_eq!(excluded, [alias, named]);
        assert_eq!(files, [fixture.join("ordinary")]);
        assert_eq!(links, [symlink]);
        Ok(())
    }

    #[test]
    fn only_a_regular_file_with_the_full_cache_signature_excludes_contents() -> Result<()> {
        use std::{os::unix::fs::symlink, process::Command};

        let root = crate::engine::testing::TempRoot::new()?;
        let root = root.path();
        for name in [
            "valid",
            "short",
            "wrong",
            "link",
            "fifo",
            "dir",
            "lowercase",
        ] {
            fs::create_dir(root.join(name))?;
            fs::write(root.join(name).join("payload"), b"payload")?;
        }
        let valid = root.join("valid").join(CACHE_TAG);
        fs::write(&valid, CACHE_SIGNATURE)?;
        let (_, short) = CACHE_SIGNATURE
            .split_last()
            .ok_or_else(|| anyhow::anyhow!("missing signature"))?;
        fs::write(root.join("short").join(CACHE_TAG), short)?;
        fs::write(root.join("wrong").join(CACHE_TAG), [short, b"x"].concat())?;
        fs::write(root.join("lowercase/cachedir.tag"), CACHE_SIGNATURE)?;
        symlink(&valid, root.join("link").join(CACHE_TAG))?;
        assert!(
            Command::new("mkfifo")
                .arg(root.join("fifo").join(CACHE_TAG))
                .status()?
                .success()
        );
        let directory_tag = root.join("dir").join(CACHE_TAG);
        fs::create_dir(&directory_tag)?;
        fs::write(directory_tag.join("also-kept"), b"payload")?;

        let rules = IgnoreRules {
            exclude_caches: true,
            ..IgnoreRules::none()
        };
        let walked = found(root, rules);
        assert_eq!(
            walked
                .iter()
                .filter_map(|event| match event {
                    Walked::CacheExcluded(path) => Some(path.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            [root.join("valid")]
        );
        assert!(
            !walked
                .iter()
                .any(|event| matches!(event, Walked::CacheTagWarning(_)))
        );
        let mut files: Vec<_> = walked
            .into_iter()
            .filter_map(|event| match event {
                Walked::File(file) => Some(file.path),
                _ => None,
            })
            .collect();
        files.sort();
        assert_eq!(
            files,
            [
                directory_tag.join("also-kept"),
                root.join("dir/payload"),
                root.join("fifo/payload"),
                root.join("link/payload"),
                root.join("lowercase/cachedir.tag"),
                root.join("lowercase/payload"),
                root.join("short").join(CACHE_TAG),
                root.join("short/payload"),
                valid,
                root.join("wrong").join(CACHE_TAG),
                root.join("wrong/payload"),
            ]
        );
        Ok(())
    }

    #[test]
    fn a_parent_walk_does_not_probe_a_cache_tag_at_a_separate_source() -> Result<()> {
        let root = crate::engine::testing::TempRoot::new()?;
        let tag = root.path().join(CACHE_TAG);
        // The separately walked source can have been replaced with a file
        // between its own walk and the parent's look.
        fs::write(&tag, CACHE_SIGNATURE)?;
        let payload = root.path().join("payload");
        fs::write(&payload, b"keep")?;
        let sources = HashSet::from([root.path(), tag.as_path()]);
        let exclusions = WalkExclusions {
            sources: Some(&sources),
            ..WalkExclusions::default()
        };
        let rules = IgnoreRules {
            exclude_caches: true,
            ..IgnoreRules::none()
        };
        let files: Vec<_> = walk(root.path(), rules, Mounts::default(), &|_| None, exclusions)
            .filter_map(|event| match event {
                Walked::File(file) => Some(file.path),
                _ => None,
            })
            .collect();
        assert_eq!(files, [payload]);
        Ok(())
    }

    #[test]
    fn a_cache_tag_replaced_after_reading_its_signature_is_refused() -> Result<()> {
        let root = crate::engine::testing::TempRoot::new()?;
        let tag = root.path().join(CACHE_TAG);
        let replacement = root.path().join("replacement");
        fs::write(&tag, CACHE_SIGNATURE)?;
        fs::write(&replacement, CACHE_SIGNATURE)?;
        let directory = open_plainly(root.path(), true)?;

        let probe = read_cache_tag(directory.as_fd(), || fs::rename(&replacement, &tag));
        let Err(error) = probe else {
            anyhow::bail!("expected a replaced tag to fail the probe");
        };
        assert_eq!(error.to_string(), "it changed as it was checked");
        Ok(())
    }

    #[test]
    fn the_walk_skips_live_scratch_even_under_another_name() -> Result<()> {
        let root = crate::engine::testing::TempRoot::new()?;
        let scratch = root.path().join(".backup-scratch-live");
        fs::create_dir(&scratch)?;
        fs::write(scratch.join(".nfs000000000001"), b"hidden")?;
        let fd = open_plainly(&scratch, true)?;
        let identity = directory_identity(&fstat(&fd)?);
        let renamed = root.path().join("renamed");
        fs::rename(&scratch, &renamed)?;
        fs::create_dir(&scratch)?;
        fs::write(scratch.join("ordinary"), b"ordinary")?;

        let files: Vec<_> = walk(
            root.path(),
            IgnoreRules::none(),
            Mounts::default(),
            &|_| None,
            WalkExclusions {
                live_scratch: Some(identity),
                ..WalkExclusions::default()
            },
        )
        .filter_map(|entry| match entry {
            Walked::File(file) => Some(file.path),
            _ => None,
        })
        .collect();
        assert_eq!(files, [scratch.join("ordinary")]);
        assert!(
            walk(
                &renamed,
                IgnoreRules::none(),
                Mounts::default(),
                &|_| None,
                WalkExclusions {
                    live_scratch: Some(identity),
                    ..WalkExclusions::default()
                },
            )
            .next()
            .is_none()
        );
        Ok(())
    }

    /// The nearest rule wins, `.backupignore` over `.gitignore`, and rules
    /// above the root apply, a `.gitignore` above a repository too.
    #[test]
    fn the_nearest_rule_decides() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let top = tmp.path().canonicalize()?;
        let root = top.join("root");
        fs::create_dir_all(root.join("sub/repo/.git"))?;
        fs::write(top.join(BACKUP_IGNORE_FILE), "*.log\n")?;
        fs::write(root.join(".gitignore"), "*.tmp\n")?;
        fs::write(root.join("sub").join(BACKUP_IGNORE_FILE), "!keep.log\n")?;
        for name in [
            "a.log",
            "a.tmp",
            "sub/keep.log",
            "sub/b.log",
            "sub/repo/c.tmp",
        ] {
            fs::write(root.join(name), b"x")?;
        }
        let files = |rules| -> Vec<PathBuf> {
            found(&root, rules)
                .into_iter()
                .filter_map(|walked| match walked {
                    Walked::File(file) => file.path.strip_prefix(&root).ok().map(Path::to_path_buf),
                    _ => None,
                })
                .filter(|path| !path.ends_with(BACKUP_IGNORE_FILE) && !path.ends_with(".gitignore"))
                .collect()
        };
        let both = IgnoreRules {
            backupignore: true,
            gitignore: true,
            exclude_caches: false,
        };
        assert_eq!(files(both), vec![PathBuf::from("sub/keep.log")]);
        assert_eq!(
            files(IgnoreRules::backupignore_only()),
            vec![
                PathBuf::from("a.tmp"),
                PathBuf::from("sub/keep.log"),
                PathBuf::from("sub/repo/c.tmp")
            ]
        );
        assert_eq!(files(IgnoreRules::none()).len(), 5);
        Ok(())
    }

    /// Rules that cannot be told leave their directory unread, and nothing
    /// below it is left out by a part of them: a file that does not parse,
    /// one that is not UTF-8, a link to nothing.
    #[test]
    fn rules_that_cannot_be_told_leave_their_directory_unread() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        let cases: [(&str, &[u8]); 2] = [("glob", b"[z-a]\n"), ("bytes", b"!keep\xff\n")];
        for (name, rules) in cases {
            fs::create_dir(root.join(name))?;
            fs::write(root.join(name).join(BACKUP_IGNORE_FILE), rules)?;
            fs::write(root.join(name).join("keep"), b"x")?;
        }
        fs::create_dir(root.join("link"))?;
        std::os::unix::fs::symlink("nowhere", root.join("link").join(BACKUP_IGNORE_FILE))?;
        let unread: Vec<PathBuf> = found(&root, IgnoreRules::backupignore_only())
            .into_iter()
            .filter_map(|walked| match walked {
                Walked::Unread {
                    path,
                    subtree: true,
                    ..
                } => Some(path),
                _ => None,
            })
            .collect();
        assert_eq!(
            unread,
            vec![root.join("bytes"), root.join("glob"), root.join("link")]
        );
        Ok(())
    }

    /// A source below a directory that can be gone through and not listed
    /// is walked, its rules above it read by path; an entry named like a
    /// file of rules that is no regular file is no file of rules, and a
    /// pipe never holds the walk up.
    #[test]
    fn what_is_above_or_named_like_rules_does_not_stop_a_walk() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir()?;
        let top = tmp.path().canonicalize()?;
        let closed = top.join("closed");
        let root = closed.join("root");
        fs::create_dir_all(root.join("dir").join(BACKUP_IGNORE_FILE))?;
        fs::create_dir_all(root.join("pipe"))?;
        // `mkfifo`, as `mknodat` is not there on every system.
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("pipe").join(BACKUP_IGNORE_FILE))
                .status()?
                .success()
        );
        fs::write(root.join("dir/kept"), b"x")?;
        fs::write(root.join("pipe/kept"), b"x")?;
        fs::write(closed.join(BACKUP_IGNORE_FILE), "kept\n!root/dir/kept\n")?;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o311))?;
        let found = found(&root, IgnoreRules::backupignore_only());
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755))?;

        let unread: Vec<&Walked> = found
            .iter()
            .filter(|walked| matches!(walked, Walked::Unread { .. }))
            .collect();
        assert_eq!(unread, Vec::<&Walked>::new());
        let files: Vec<&Path> = found
            .iter()
            .filter_map(|walked| match walked {
                Walked::File(file) => Some(file.path.as_path()),
                _ => None,
            })
            .collect();
        assert!(files.contains(&root.join("dir/kept").as_path()));
        assert!(!files.contains(&root.join("pipe/kept").as_path()));
        Ok(())
    }

    /// A file listed is read from the directory the walk opened, whatever
    /// takes the directory's path afterwards; what took the file's own name
    /// in it is not read through.
    #[test]
    fn a_file_is_read_from_where_it_was_listed() -> Result<()> {
        use crate::utils::hash::{blake3_keyed_bytes, hash_observed_at};

        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?.join("root");
        let elsewhere = tmp.path().canonicalize()?.join("elsewhere");
        fs::create_dir_all(root.join("d"))?;
        fs::create_dir_all(&elsewhere)?;
        fs::write(root.join("d/f"), b"listed")?;
        fs::write(root.join("d/g"), b"listed too")?;
        fs::write(elsewhere.join("f"), b"elsewhere")?;
        let mut listed: Vec<Listed> = walk(
            &root,
            IgnoreRules::none(),
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        )
        .filter_map(|walked| match walked {
            Walked::File(file) => Some(file),
            _ => None,
        })
        .collect();
        listed.sort_by(|a, b| a.path.cmp(&b.path));
        let [f, g] = listed.as_slice() else {
            return Err(anyhow::anyhow!("two files listed: {listed:?}"));
        };

        fs::rename(root.join("d"), tmp.path().join("moved"))?;
        std::os::unix::fs::symlink(&elsewhere, root.join("d"))?;
        let key = [3_u8; 32];
        let read = hash_observed_at(f.directory.as_fd(), OsStr::new("f"), &key)?;
        assert_eq!(read.id, blake3_keyed_bytes(b"listed", &key));
        assert!(!read.torn);

        fs::remove_file(tmp.path().join("moved/g"))?;
        std::os::unix::fs::symlink(elsewhere.join("f"), tmp.path().join("moved/g"))?;
        assert!(hash_observed_at(g.directory.as_fd(), OsStr::new("g"), &key).is_err());
        Ok(())
    }

    /// A directory of the same device moved into the place of the one that
    /// was seen is not taken for it; a path with a link on the way is not
    /// opened plainly; and a root on another device than its volumes were
    /// looked at on is not walked.
    #[test]
    fn what_took_a_place_is_not_taken_for_what_was_there() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let top = tmp.path().canonicalize()?;
        fs::create_dir_all(top.join("a/f"))?;
        fs::create_dir_all(top.join("b/g"))?;
        let seen = statat(CWD, top.join("a"), AtFlags::SYMLINK_NOFOLLOW)?;
        fs::rename(top.join("a"), top.join("old"))?;
        fs::rename(top.join("b"), top.join("a"))?;
        assert!(open_checked(CWD, &top.join("a"), &top.join("a"), &seen).is_err());
        let now = statat(CWD, top.join("a"), AtFlags::SYMLINK_NOFOLLOW)?;
        assert!(open_checked(CWD, &top.join("a"), &top.join("a"), &now).is_ok());

        std::os::unix::fs::symlink(top.join("a"), top.join("link"))?;
        assert!(open_plainly(&top.join("a/g"), true).is_ok());
        assert!(open_plainly(&top.join("link/g"), true).is_err());

        // A root with a link on the way to it is not walked through it.
        let through: Vec<Walked> = walk(
            &top.join("link"),
            IgnoreRules::none(),
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        )
        .collect();
        assert!(
            matches!(through.as_slice(), [Walked::Unread { subtree: true, .. }]),
            "{through:?}"
        );
        let root = statat(CWD, "/", AtFlags::empty())?;
        let a = statat(CWD, top.join("a"), AtFlags::SYMLINK_NOFOLLOW)?;
        let elsewhere = (device_of(&a).wrapping_add(1), 2);
        assert_eq!(volume_gone(Path::new("/"), elsewhere), Some(false));
        assert_eq!(
            volume_gone(Path::new("/"), (device_of(&root), file_number_of(&root))),
            Some(false)
        );
        assert_eq!(volume_gone(&top.join("a"), elsewhere), Some(true));
        assert_eq!(
            volume_gone(&top.join("a"), (device_of(&a), file_number_of(&a))),
            Some(false)
        );
        assert_eq!(volume_gone(&top.join("nothing"), elsewhere), Some(true));

        let elsewhere = Mounts {
            root_mount: Some(MountIdentity {
                dev: device_of(&now).wrapping_add(1),
                ino: file_number_of(&now),
                mount: None,
            }),
            ..Mounts::default()
        };
        let found: Vec<Walked> = walk(
            &top.join("a"),
            IgnoreRules::none(),
            elsewhere,
            &|_| None,
            WalkExclusions::default(),
        )
        .collect();
        assert!(
            matches!(found.as_slice(), [Walked::Unread { subtree: true, .. }]),
            "{found:?}"
        );
        Ok(())
    }

    /// Links are told, never followed; a directory is walked into from its
    /// parent.
    #[test]
    fn links_are_not_followed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?.join("root");
        let outside = tmp.path().canonicalize()?.join("outside");
        fs::create_dir_all(root.join("d"))?;
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("f"), b"x")?;
        fs::write(root.join("d/g"), b"x")?;
        std::os::unix::fs::symlink(&outside, root.join("link"))?;
        let shapes: Vec<(&str, PathBuf)> = found(&root, IgnoreRules::none())
            .into_iter()
            .map(|walked| match walked {
                Walked::Directory { held, .. } => ("directory", held.path),
                Walked::File(file) => ("file", file.path),
                Walked::Other(other) => ("other", other.path),
                Walked::Mount { path, .. } => ("mount", path),
                Walked::Within { .. } => ("within", PathBuf::new()),
                Walked::Unread { path, .. } => ("unread", path),
                Walked::Skipped { path, .. } => ("skipped", path),
                Walked::CacheExcluded(path) => ("cache", path),
                Walked::DestinationExcluded(path) => ("destination", path),
                Walked::CacheTagWarning(_) => ("tag warning", PathBuf::new()),
            })
            .collect();
        assert_eq!(
            shapes,
            vec![
                ("directory", root.clone()),
                ("directory", root.join("d")),
                ("file", root.join("d/g")),
                ("other", root.join("link")),
            ]
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fat_and_exfat_are_told_by_their_magic_numbers() {
        assert!(is_fat_magic(0x4d44));
        assert!(is_fat_magic(0x2011_BAB0));
        // ext4, tmpfs, btrfs and xfs keep a change time.
        for other in [0xEF53, 0x0102_1994, 0x9123_683E, 0x5846_5342] {
            assert!(!is_fat_magic(other));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn fat_and_exfat_are_told_by_their_names() {
        for fat in [&b"msdos"[..], b"msdosfs", b"exfat"] {
            assert!(is_fat_name(fat));
        }
        for other in [&b"apfs"[..], b"hfs", b"ufs", b"zfs", b"msdo", b""] {
            assert!(!is_fat_name(other));
        }
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn a_change_of_attributes_alone_is_not_expected_to_show_on_zfs() {
        for told in [&b"apfs"[..], b"hfs", b"ufs"] {
            assert!(is_attrs_ctime_name(told));
        }
        for other in [&b"zfs"[..], b"nfs", b"fusefs", b"tmpfs", b""] {
            assert!(!is_attrs_ctime_name(other));
        }
    }

    /// A volume is the same looked at by a descriptor or by its path, and
    /// the one a temporary directory is on keeps a change time.
    #[test]
    fn a_volume_is_told_alike_by_descriptor_and_by_path() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let fd = openat(
            CWD,
            tmp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let dev = device_of(&fstat(&fd)?);
        let disks = DiskUuids::default();
        let volume = Volume::of(fd.as_fd(), dev, &disks);
        assert_eq!(volume, Volume::at(tmp.path(), dev, &disks));
        assert!(!volume.no_ctime);
        assert_ne!(volume.id, Some(0));
        let (mount, .., on_it) =
            volume_of(tmp.path(), &Mounts::default()).ok_or_else(|| anyhow::anyhow!("none"))?;
        assert!(tmp.path().starts_with(&mount));
        assert!(!on_it.no_ctime);
        Ok(())
    }

    /// An `f_fsid` that is the number of the device the filesystem is
    /// mounted from, in either encoding of the kernel, or zero, is no
    /// identity; one of the filesystem's own is.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_fsid_that_is_the_device_number_is_no_identity() {
        let sdb1 = rustix::fs::makedev(8, 17);
        assert_eq!(fsid_identity(0x811, sdb1), None);
        assert_eq!(fsid_identity(0, sdb1), None);
        // A minor number past 255: the two encodings differ.
        let wide = rustix::fs::makedev(8, 300);
        assert_eq!(fsid_identity(0x0010_082c, wide), None);
        assert_eq!(fsid_identity(0x092c, wide), None);
        let nvme = rustix::fs::makedev(259, 3);
        assert_eq!(fsid_identity(0x0001_0303, nvme), None);
        assert_eq!(fsid_identity(nvme, nvme), None);
        // From the UUID of the filesystem (ext4, btrfs): its own.
        let own = 0x9d2e_db9e_a808_b076;
        assert_eq!(fsid_identity(own, sdb1), Some(own));
        assert_eq!(fsid_identity(0x812, sdb1), Some(0x812));
    }

    /// The identity of a block device is told by the one link of
    /// `/dev/disk/by-uuid` that leads to it, and a device without a block
    /// node has none. Where the system keeps no such directory, nothing is
    /// told.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_block_device_is_told_by_its_link_in_by_uuid() -> Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        let disks = DiskUuids::default();
        assert_eq!(disks.of(rustix::fs::makedev(0, 50)), None);
        let Ok(links) = fs::read_dir("/dev/disk/by-uuid") else {
            return Ok(());
        };
        let mut by_device: HashMap<u64, Vec<OsString>> = HashMap::new();
        for link in links {
            let link = link?;
            if let Ok(target) = fs::metadata(link.path())
                && target.file_type().is_block_device()
            {
                by_device
                    .entry(target.rdev())
                    .or_default()
                    .push(link.file_name());
            }
        }
        for (dev, names) in by_device {
            let expected = match names.as_slice() {
                [name] => uuid_identity(name),
                _ => None,
            };
            assert_eq!(disks.of(dev), expected);
        }
        Ok(())
    }
}
