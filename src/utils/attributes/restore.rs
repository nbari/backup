//! Attribute I/O on a held restore descriptor, with bounded reads.

use super::{SYSTEM, encoding, platform, policy, posix};
use std::{io, os::fd::BorrowedFd};

pub(crate) use super::posix::{ACCESS, DEFAULT};
pub(crate) const POSIX: bool = SYSTEM == policy::LINUX;

/// A checked wire set, retaining only its original bytes.
#[derive(Default)]
pub(crate) struct Set(Vec<u8>);

impl Set {
    pub fn checked(
        bytes: Vec<u8>,
        system: u8,
        mode: u32,
        access: bool,
        default: bool,
    ) -> anyhow::Result<Self> {
        let (kind, acl_mode, default_found) = encoding::check(&bytes)?;
        anyhow::ensure!(
            system == kind
                && acl_mode.is_some() == access
                && acl_mode.is_none_or(|acl| acl == mode & 0o777)
                && default_found == default,
            "Attribute set disagrees with its entry"
        );
        Ok(Self(bytes))
    }

    pub fn acl(&self, key: &[u8]) -> Option<&[u8]> {
        encoding::members(&self.0).find_map(|(name, value)| (name == key).then_some(value))
    }

    fn plain(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        encoding::members(&self.0).filter(|(name, _)| {
            self.0.get(1) == Some(&SYSTEM) && policy::classify(SYSTEM, name) == policy::Name::Plain
        })
    }

    pub fn omitted(&self) -> bool {
        encoding::members(&self.0).any(|(name, _)| {
            if self.0.get(1) == Some(&SYSTEM) {
                !matches!(
                    policy::classify(SYSTEM, name),
                    policy::Name::Plain | policy::Name::Access | policy::Name::Default
                )
            } else {
                true
            }
        })
    }

    pub fn write_plain(&self, fd: BorrowedFd<'_>, remove_extra: bool) -> bool {
        let mut ok = true;
        for (name, expected) in self.plain() {
            ok &= set_plain(fd, name, expected).is_ok() && matches_value(fd, name, expected);
        }
        if remove_extra {
            ok &= self.extras(fd, |name| platform::remove(fd, name).is_ok());
        }
        ok
    }

    /// Fill absent names without changing a value or removing an extra name.
    pub fn fill_plain(&self, fd: BorrowedFd<'_>) -> (bool, bool, bool) {
        let (mut added, mut different, mut refused) = (false, false, false);
        for (name, value) in self.plain() {
            match platform::get(fd, name, &mut []) {
                Err(err) if platform::no_data(&err) => {
                    let given =
                        set_plain(fd, name, value).is_ok() && matches_value(fd, name, value);
                    added |= given;
                    refused |= !given;
                }
                Ok(_) => different |= !matches_value(fd, name, value),
                Err(_) => refused = true,
            }
        }
        different |= !self.extras(fd, |_| false);
        (added, different, refused)
    }

    pub fn plain_matches(
        &self,
        fd: BorrowedFd<'_>,
        complete: bool,
        probe: Option<BorrowedFd<'_>>,
    ) -> (bool, bool) {
        let (mut matches, mut refused) = (true, false);
        for (name, value) in self.plain() {
            let same = matches_value(fd, name, value);
            let replay = probe.map(|stage| set_plain(stage, name, value));
            let omitted = if same {
                false
            } else {
                let read = platform::get(fd, name, &mut []);
                let unsupported = read
                    .as_ref()
                    .is_err_and(|err| err.kind() == io::ErrorKind::Unsupported);
                let write_refused = replay.is_some_and(|set| {
                    set.is_err_and(|err| {
                        space_error(&err)
                            || matches!(
                                err.kind(),
                                io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                            )
                    })
                });
                unsupported || (write_refused && read.is_err_and(|err| platform::no_data(&err)))
            };
            refused |= omitted;
            matches &= same || omitted;
        }
        (
            matches && (!complete || self.extras(fd, |_| false)),
            refused,
        )
    }

    pub fn write_priority_acl(
        &self,
        fd: BorrowedFd<'_>,
        name: &[u8],
        value: &[u8],
    ) -> (bool, bool) {
        match set_acl(fd, name, value) {
            Ok(()) => (true, true),
            Err(err) if space_error(&err) => {
                let mut removed = true;
                for (name, _) in self.plain() {
                    removed &= match platform::remove(fd, name) {
                        Ok(()) => true,
                        Err(err) => platform::no_data(&err),
                    };
                }
                let acl = set_acl(fd, name, value).is_ok();
                let plain = (!acl || name != ACCESS || open_acl_to_owner(fd))
                    && self.write_plain(fd, false);
                (acl, plain && removed)
            }
            Err(_) => (false, true),
        }
    }
    fn extras(&self, fd: BorrowedFd<'_>, mut extra: impl FnMut(&[u8]) -> bool) -> bool {
        let mut small = [0; 512];
        let mut large;
        let names = match platform::list(fd, &mut small) {
            Ok(n) => small.get(..n),
            Err(err) if err.raw_os_error() == Some(libc::ERANGE) => {
                large = vec![0; encoding::PLAIN + 1];
                platform::list(fd, &mut large)
                    .ok()
                    .and_then(|n| large.get(..n))
            }
            Err(err) if err.kind() == io::ErrorKind::Unsupported => return true,
            Err(_) => return false,
        };
        let Some(names) = names.and_then(platform::names) else {
            return false;
        };
        let mut ok = true;
        for name in names {
            if policy::classify(SYSTEM, name) == policy::Name::Plain
                && !self.plain().any(|(kept, _)| kept == name)
            {
                ok &= extra(name);
            }
        }
        ok
    }
}

/// A just-written access ACL can make the staged file read-only before the
/// plain values are put back. The caller sets and checks the final mode.
pub(crate) fn open_acl_to_owner(fd: BorrowedFd<'_>) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|stat| {
        let mode = rustix::fs::Mode::from_raw_mode(stat.st_mode);
        mode.contains(rustix::fs::Mode::WUSR)
            || rustix::fs::fchmod(fd, mode | rustix::fs::Mode::WUSR).is_ok()
    })
}

fn matches_value(fd: BorrowedFd<'_>, name: &[u8], expected: &[u8]) -> bool {
    // One extra byte distinguishes a longer value on a volume that truncates reads.
    let mut actual = vec![0; expected.len() + 1];
    matches!(platform::get(fd, name, &mut actual), Ok(n) if actual.get(..n) == Some(expected))
}

pub(crate) fn acl_absent(fd: BorrowedFd<'_>, name: &[u8]) -> bool {
    !POSIX
        || platform::get(fd, name, &mut [])
            .is_err_and(|err| platform::no_data(&err) || err.kind() == io::ErrorKind::Unsupported)
}

pub(crate) fn acl_unsupported(fd: BorrowedFd<'_>) -> bool {
    !POSIX
        || platform::get(fd, ACCESS, &mut [])
            .is_err_and(|err| err.kind() == io::ErrorKind::Unsupported)
}

pub(crate) fn acl_present(fd: BorrowedFd<'_>, name: &[u8]) -> bool {
    POSIX && platform::get(fd, name, &mut []).is_ok()
}

pub(crate) fn clear_acl(fd: BorrowedFd<'_>, name: &[u8]) -> bool {
    if acl_absent(fd, name) {
        return true;
    }
    // The read-back, not the remove's result, decides whether it is gone.
    match platform::remove(fd, name) {
        Ok(()) | Err(_) => acl_absent(fd, name),
    }
}

pub(crate) fn acl_matches(fd: BorrowedFd<'_>, name: &[u8], expected: Option<&[u8]>) -> bool {
    let Some(expected) = expected else {
        return acl_absent(fd, name);
    };
    compare_acl(fd, name, expected, |actual, expected| actual == expected)
}

pub(crate) fn same_access(fd: BorrowedFd<'_>, expected: &[u8]) -> bool {
    compare_acl(fd, ACCESS, expected, posix::same_access)
}

pub(crate) fn access_with_mode(acl: &[u8], mode: u32) -> Vec<u8> {
    posix::with_mode(acl, mode)
}

fn compare_acl(
    fd: BorrowedFd<'_>,
    name: &[u8],
    expected: &[u8],
    compare: impl FnOnce(&[u8], &[u8]) -> bool,
) -> bool {
    let mut actual = vec![0; expected.len() + 1];
    let Ok(n) = platform::get(fd, name, &mut actual) else {
        return false;
    };
    let Some(actual) = actual.get_mut(..n) else {
        return false;
    };
    posix::sort_named(actual);
    compare(actual, expected)
}

pub(crate) fn acl_grants_more(
    fd: BorrowedFd<'_>,
    ids: (u32, u32),
    recorded: Option<&[u8]>,
    mode: u32,
    recorded_ids: (u32, u32),
) -> bool {
    let Ok(size @ 1..=65536) = platform::get(fd, ACCESS, &mut []) else {
        return false;
    };
    let mut raw = vec![0; size];
    if !platform::get(fd, ACCESS, &mut raw).is_ok_and(|read| read == size) {
        return false;
    }
    posix::sort_named(&mut raw);
    posix::grants_more(&raw, ids, recorded, mode, recorded_ids)
}

pub(crate) fn write_acl(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> bool {
    set_acl(fd, name, value).is_ok()
}

fn set_acl(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    if REFUSE_ACL_WRITE.get() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    #[cfg(test)]
    if SPACE_FOR_ACL.get() && platform::get(fd, b"user.crowds-acl", &mut []).is_ok() {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    if POSIX {
        platform::set(fd, name, value)
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn set_plain(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(&errno) = REFUSE_PLAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(name)
    {
        return Err(io::Error::from_raw_os_error(errno));
    }
    #[cfg(test)]
    if SPACE_FOR_ACL.get() && name == b"user.crowds-acl" && acl_present(fd, ACCESS) {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    platform::set(fd, name, value)
}

fn space_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSPC | libc::EDQUOT | libc::E2BIG)
    )
}

#[cfg(test)]
thread_local! {
    pub(crate) static REFUSE_ACL_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static SPACE_FOR_ACL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
static REFUSE_PLAIN: std::sync::Mutex<std::collections::BTreeMap<&'static [u8], i32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(all(test, target_os = "linux"))]
pub(crate) struct PlainRefusal(&'static [u8]);

#[cfg(all(test, target_os = "linux"))]
impl PlainRefusal {
    pub(crate) fn at(name: &'static [u8], errno: i32) -> Self {
        REFUSE_PLAIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name, errno);
        Self(name)
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for PlainRefusal {
    fn drop(&mut self) {
        REFUSE_PLAIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(self.0);
    }
}
