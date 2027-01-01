//! Observe attributes only on held, checked file or directory descriptors.

#[allow(dead_code)] // no system uses the forms of all the others
mod acl_items;
mod capture;
pub(crate) mod encoding;
mod nfs4;
mod platform;
mod policy;
mod posix;
pub(crate) mod resource;
pub(crate) mod restore;

pub(crate) const SYSTEM: u8 = platform::SYSTEM;
pub(crate) use policy::CAPABILITY_NAME;

use crate::utils::{format::escaped_path, stat::Observed};
use std::{
    collections::BTreeMap,
    os::fd::BorrowedFd,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

pub(crate) const COMPLETE: i64 = 1;
pub(crate) const INCOMPLETE: i64 = 2;
pub(crate) const LIMIT: u8 = 1;
pub(crate) const REFUSED: u8 = 2;
pub(crate) const UNSTABLE: u8 = 4;
pub(crate) const ACL_KIND: u8 = 8;
pub(crate) const CAPABILITY: u8 = 16;
pub(crate) const OTHER: u8 = 32;
pub(crate) const ABSENT: i64 = 1;
pub(crate) const RECORDED: i64 = 2;
pub(crate) const UNKNOWN: i64 = 3;

/// An observation recorded in the working catalog and names image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum State {
    Absent = 0,
    Present = 1,
    Unsupported = 2,
    /// Something was lost: unread, unstable, over a limit, or of a kind that
    /// cannot be saved. What was read beside it is kept in the set. Only the
    /// working catalog has the reason.
    Unreadable = 3,
    /// Nothing was lost: nobody looked, or all names are ignored by rule.
    Omitted = 4,
}

impl State {
    pub(crate) const fn of_flags(flags: crate::utils::file_flags::Observation) -> Self {
        use crate::utils::file_flags::Observation;
        match flags {
            Observation::Omitted => Self::Omitted,
            Observation::Unsupported => Self::Unsupported,
            Observation::Unreadable => Self::Unreadable,
            Observation::Known(0) => Self::Absent,
            Observation::Known(_) => Self::Present,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub data: Option<Arc<Vec<u8>>>,
    pub indirect: BTreeMap<Vec<u8>, resource::Staged>,
    pub state: i64,
    pub missing: u8,
    pub system: u8,
    pub access: i64,
    pub default: i64,
    pub attrs_state: State,
    pub acl_state: State,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("state", &self.state)
            .field("missing", &self.missing)
            .field("system", &self.system)
            .field("access", &self.access)
            .field("default", &self.default)
            .finish_non_exhaustive()
    }
}

impl Snapshot {
    pub fn failed(directory: bool, missing: u8) -> Self {
        Self {
            data: None,
            indirect: BTreeMap::new(),
            state: INCOMPLETE,
            missing,
            system: platform::SYSTEM,
            access: UNKNOWN,
            default: if directory { UNKNOWN } else { 0 },
            attrs_state: State::Unreadable,
            acl_state: State::Unreadable,
        }
    }

    pub fn withhold_capability(&mut self) {
        let Some(bytes) = &self.data else { return };
        let items = encoding::members(bytes);
        if !items
            .clone()
            .any(|(kind, name, _)| kind == encoding::PROTECTED && name == CAPABILITY_NAME)
        {
            return;
        }
        let remaining = items
            .filter(|(kind, name, _)| *kind != encoding::PROTECTED || *name != CAPABILITY_NAME);
        self.attrs_state = State::Unreadable;
        self.data = encoding::encode(self.system, remaining).map(Arc::new);
        self.missing |= CAPABILITY;
        self.state = INCOMPLETE;
    }

    pub fn reusable(&self) -> bool {
        self.missing & (REFUSED | UNSTABLE) == 0
    }
}

#[derive(Default)]
pub(crate) struct Notices {
    missing: Mutex<BTreeMap<&'static str, (u64, Vec<String>)>>,
}

impl Notices {
    pub fn note(&self, missing: u8, path: &Path) {
        if missing == 0 {
            return;
        }
        let mut all = self.missing.lock().unwrap_or_else(PoisonError::into_inner);
        for (bit, label) in [
            (LIMIT, "attribute limit exceeded"),
            (REFUSED, "attribute or ACL unread"),
            (UNSTABLE, "attribute or ACL unstable or unconfirmed"),
            (ACL_KIND, "unsupported ACL"),
            (CAPABILITY, "file capabilities could not be saved"),
            (OTHER, "other attributes left out"),
        ] {
            if missing & bit == 0 {
                continue;
            }
            let (count, samples) = all.entry(label).or_default();
            *count = count.saturating_add(1);
            if samples.len() < 4 {
                let sample = escaped_path(path);
                if !samples.contains(&sample) {
                    samples.push(sample);
                }
            }
        }
    }

    pub fn warnings(&self) -> Vec<String> {
        self.missing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(kind, (n, samples))| {
                format!("Extended attributes: {kind} ({n}); {}", samples.join(", "))
            })
            .collect()
    }
}

pub(crate) fn stable(
    fd: BorrowedFd<'_>,
    expected: Observed,
    directory: bool,
    record_access: bool,
    scratch: Option<&crate::storage::spool::Scratch>,
) -> Snapshot {
    capture::stable(
        || {
            rustix::fs::fstat(fd)
                .map(|s| Observed::of_stat(&s))
                .map_err(Into::into)
        },
        || capture::plain(fd, scratch),
        || capture::acls(fd, directory),
        || capture::nfs4_acl(fd),
        expected,
        directory,
        record_access,
    )
}

/// A changed value can still contain a chunk at its old offset.
pub(crate) fn current_value<'a>(
    fd: BorrowedFd<'a>,
    name: &[u8],
) -> std::io::Result<Option<Box<dyn std::io::Read + 'a>>> {
    #[cfg(target_os = "linux")]
    const ABSENT_VALUE: i32 = libc::ENODATA;
    #[cfg(not(target_os = "linux"))]
    const ABSENT_VALUE: i32 = libc::ENOATTR;
    match platform::get(fd, name, &mut []) {
        Ok(size) => read_native(fd, name, size as u64).map(Some),
        Err(err) if err.raw_os_error() == Some(ABSENT_VALUE) => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn read_native<'a>(
    fd: BorrowedFd<'a>,
    name: &[u8],
    size: u64,
) -> std::io::Result<Box<dyn std::io::Read + 'a>> {
    use std::io::{Cursor, ErrorKind};
    if platform::get(fd, name, &mut [])? as u64 != size {
        return Err(ErrorKind::InvalidData.into());
    }
    if resource::native(name) {
        return Ok(Box::new(resource::reader(fd, size)));
    }
    let size = usize::try_from(size).map_err(|_| ErrorKind::InvalidData)?;
    if size > encoding::INDIRECT_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size + 1];
    if platform::get(fd, name, &mut bytes)? != size {
        return Err(ErrorKind::InvalidData.into());
    }
    bytes.truncate(size);
    Ok(Box::new(Cursor::new(bytes)))
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) use capture::matrix as test_matrix;

#[cfg(test)]
pub(crate) fn test_capture_values(values: &[(&[u8], &[u8])]) -> Snapshot {
    capture::with_test_values(values)
}

#[cfg(test)]
pub(crate) fn test_set_native(
    fd: BorrowedFd<'_>,
    name: &[u8],
    bytes: &[u8],
) -> std::io::Result<()> {
    platform::set(fd, name, bytes)
}
