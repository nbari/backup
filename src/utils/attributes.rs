//! Observe attributes only on held, checked file or directory descriptors.

mod capture;
pub(crate) mod encoding;
mod nfs4;
mod platform;
mod policy;
mod posix;
pub(crate) mod restore;

pub(crate) const SYSTEM: u8 = platform::SYSTEM;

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
    Unreadable = 3,
    Omitted = 4,
}

impl State {
    pub(crate) const fn of_flags(flags: Option<u64>) -> Self {
        match flags {
            None => Self::Omitted,
            Some(0) => Self::Absent,
            Some(_) => Self::Present,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub data: Option<Arc<Vec<u8>>>,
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
            state: INCOMPLETE,
            missing,
            system: platform::SYSTEM,
            access: UNKNOWN,
            default: if directory { UNKNOWN } else { 0 },
            attrs_state: State::Unreadable,
            acl_state: State::Unreadable,
        }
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
            (CAPABILITY, "file capabilities"),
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
) -> Snapshot {
    capture::stable(
        || {
            rustix::fs::fstat(fd)
                .map(|s| Observed::of_stat(&s))
                .map_err(Into::into)
        },
        || capture::plain(fd),
        || capture::acls(fd, directory),
        || capture::nfs4_acl(fd),
        expected,
        directory,
        record_access,
    )
}
