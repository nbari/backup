//! The stability bracket and the byte/name budgets of one look.

use super::{
    ABSENT, ACL_KIND, CAPABILITY, COMPLETE, INCOMPLETE, LIMIT, OTHER, RECORDED, REFUSED, Snapshot,
    State, UNKNOWN, UNSTABLE,
    encoding::{self, NAMES, PLAIN, VALUE},
    nfs4, platform,
    policy::{self, Name},
    posix,
};
use crate::utils::stat::Observed;
use std::{collections::BTreeMap, io, os::fd::BorrowedFd, sync::Arc};

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[derive(Eq, PartialEq)]
pub(super) enum Acl {
    Absent,
    Found(Vec<u8>),
    Unsupported,
    Unknown(u8),
}

impl From<Result<Option<Vec<u8>>, u8>> for Acl {
    fn from(read: Result<Option<Vec<u8>>, u8>) -> Self {
        match read {
            Ok(None) => Self::Absent,
            Ok(Some(value)) => Self::Found(value),
            Err(bit) => Self::Unknown(bit),
        }
    }
}

#[derive(Default, Eq, PartialEq)]
pub(super) struct Plain {
    kept: BTreeMap<Vec<u8>, Vec<u8>>,
    missing: u8,
    ignored: bool,
    unsupported: bool,
    nfs4: Option<Acl>,
}

pub(super) fn stable(
    stat: impl Fn() -> io::Result<Observed>,
    read_plain: impl Fn() -> Plain,
    acls: impl Fn() -> (Acl, Acl),
    nfs4_acl: impl Fn() -> Acl,
    expected: Observed,
    directory: bool,
    record_access: bool,
) -> Snapshot {
    let mut why = UNSTABLE;
    for _ in 0..2 {
        let Ok(before) = stat() else {
            why = REFUSED;
            continue;
        };
        let plain = read_plain();
        let first = acls();
        let after = stat();
        let second = acls();
        let nfs4_changed = plain
            .nfs4
            .as_ref()
            .is_some_and(|first| *first != nfs4_acl());
        if first == second
            && !nfs4_changed
            && after.as_ref().is_ok_and(|after| {
                before.attributes.same_access(after.attributes)
                    && (before.signature.dev, before.signature.ino)
                        == (after.signature.dev, after.signature.ino)
                    // If content is moving, stat alone cannot bracket the plain
                    // attributes. Confirm them independently, like the ACLs.
                    && (directory || *after == before || plain == read_plain())
            })
            && (plain.missing | acl_failure(&first)) & UNSTABLE == 0
        {
            let same_access = before.attributes.same_access(expected.attributes);
            let mut first = first;
            if !same_access {
                if !directory {
                    return Snapshot::failed(false, UNSTABLE);
                }
                first.0 = Acl::Unknown(UNSTABLE);
            }
            return assemble(plain, first, expected, directory, record_access);
        }
        why = if after.is_err() { REFUSED } else { UNSTABLE };
        if nfs4_changed {
            why |= ACL_KIND;
        }
    }
    Snapshot::failed(directory, why)
}

fn acl_failure((access, default): &(Acl, Acl)) -> u8 {
    let bit = |acl: &Acl| if let Acl::Unknown(bit) = acl { *bit } else { 0 };
    bit(access) | bit(default)
}

fn assemble(
    mut plain: Plain,
    (access, default): (Acl, Acl),
    expected: Observed,
    directory: bool,
    record_access: bool,
) -> Snapshot {
    let attrs_state = if !plain.kept.is_empty() {
        State::Present
    } else if plain.missing & (REFUSED | UNSTABLE) != 0 {
        State::Unreadable
    } else if plain.ignored || plain.missing & (LIMIT | CAPABILITY | OTHER) != 0 {
        State::Omitted
    } else if plain.unsupported {
        State::Unsupported
    } else {
        State::Absent
    };
    let nfs4_missing = match &plain.nfs4 {
        None => 0,
        Some(Acl::Found(bytes)) if nfs4::mode_only(bytes) => 0,
        Some(Acl::Found(_)) => ACL_KIND,
        Some(Acl::Absent | Acl::Unsupported) => ACL_KIND | UNSTABLE,
        Some(Acl::Unknown(bit)) => ACL_KIND | bit,
    };
    let listed_acl_missing = (plain.missing & ACL_KIND) | nfs4_missing;
    plain.missing |= listed_acl_missing;
    let mut state = |name: &[u8], acl, valid: &dyn Fn(&[u8]) -> bool| match acl {
        Acl::Absent => (ABSENT, State::Absent),
        // There are no restorable bytes on this filesystem.
        Acl::Unsupported => (ABSENT, State::Unsupported),
        Acl::Found(mut value) => {
            posix::sort_named(&mut value);
            if valid(&value) {
                plain.kept.insert(name.to_vec(), value);
                (RECORDED, State::Present)
            } else if name == posix::ACCESS && !record_access {
                plain.missing |= UNSTABLE;
                (UNKNOWN, State::Omitted)
            } else {
                plain.missing |= REFUSED;
                (UNKNOWN, State::Unreadable)
            }
        }
        Acl::Unknown(bit) => {
            plain.missing |= bit;
            let state = if bit & (REFUSED | UNSTABLE) != 0 {
                State::Unreadable
            } else {
                State::Omitted
            };
            (UNKNOWN, state)
        }
    };
    let (access, access_state) = state(
        posix::ACCESS,
        if listed_acl_missing != 0
            && !matches!(access, Acl::Unknown(bit) if bit & (REFUSED | UNSTABLE) != 0)
        {
            Acl::Unknown(listed_acl_missing)
        } else {
            access
        },
        &|value| record_access && posix::mode(value) == Some(expected.attributes.mode & 0o777),
    );
    let (default, default_state) = if directory {
        state(posix::DEFAULT, default, &|value| {
            posix::mode(value).is_some()
        })
    } else {
        (0, State::Absent)
    };
    let acl_state = [
        State::Present,
        State::Unreadable,
        State::Omitted,
        State::Unsupported,
    ]
    .into_iter()
    .find(|state| *state == access_state || *state == default_state)
    .unwrap_or(State::Absent);
    let data = encoding::encode(
        platform::SYSTEM,
        plain
            .kept
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice())),
    )
    .map(Arc::new);
    Snapshot {
        data,
        state: if plain.missing == 0 {
            COMPLETE
        } else {
            INCOMPLETE
        },
        missing: plain.missing,
        system: platform::SYSTEM,
        access,
        default,
        attrs_state,
        acl_state,
    }
}

pub(super) fn plain(fd: BorrowedFd<'_>) -> Plain {
    let mut small = [0; 512];
    let mut large;
    let list = match platform::list(fd, &mut small) {
        Err(err) if err.raw_os_error() == Some(libc::ERANGE) => {
            large = vec![0; PLAIN + 1];
            platform::list(fd, &mut large).map(|n| large.get(..n))
        }
        result => result.map(|n| small.get(..n)),
    };
    let list = match list {
        Ok(Some(names)) => platform::names(names).ok_or(REFUSED),
        Ok(None) => Err(LIMIT),
        Err(err) if platform::unsupported(&err) => {
            return Plain {
                unsupported: true,
                ..Plain::default()
            };
        }
        Err(err) => Err(reason(&err)),
    };
    read_plain(list, |name, limit| value(fd, name, limit))
}

fn read_plain(
    names: Result<Vec<&[u8]>, u8>,
    mut read: impl FnMut(&[u8], usize) -> Result<Option<Vec<u8>>, u8>,
) -> Plain {
    let mut plain = Plain::default();
    let names = match names {
        Ok(names) => names,
        Err(bit) => {
            plain.missing = bit;
            return plain;
        }
    };
    let (mut remaining, mut names_left) = (PLAIN, NAMES);
    for name in names {
        match policy::classify(platform::SYSTEM, name) {
            Name::Ignore => plain.ignored = true,
            Name::Access | Name::Default => (),
            Name::Nfs4 => plain.nfs4 = Some(Acl::from(read(name, VALUE))),
            Name::Excluded(bit) => plain.missing |= bit,
            Name::Plain if names_left == 0 || remaining < name.len() => {
                plain.missing |= LIMIT;
            }
            Name::Plain => {
                names_left -= 1;
                match read(name, VALUE.min(remaining - name.len())) {
                    Ok(Some(value)) => {
                        remaining -= name.len() + value.len();
                        plain.kept.insert(name.to_vec(), value);
                    }
                    Ok(None) => plain.missing |= UNSTABLE,
                    Err(bit) => plain.missing |= bit,
                }
            }
        }
    }
    plain
}

pub(super) fn nfs4_acl(fd: BorrowedFd<'_>) -> Acl {
    value(fd, nfs4::NAME, VALUE).into()
}

pub(super) fn acls(fd: BorrowedFd<'_>, directory: bool) -> (Acl, Acl) {
    #[cfg(target_os = "linux")]
    {
        let read = |name| match platform::get(fd, name, &mut []) {
            Err(err) if platform::unsupported(&err) => Acl::Unsupported,
            size => read_value(fd, name, VALUE, size).into(),
        };
        (
            read(posix::ACCESS),
            if directory {
                read(posix::DEFAULT)
            } else {
                Acl::Absent
            },
        )
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let (access, default) = platform::excluded_acls(fd, directory);
        let state = |found| match found {
            Ok(false) => Acl::Absent,
            Ok(true) => Acl::Unknown(ACL_KIND),
            Err(err) if platform::unsupported(&err) => Acl::Unsupported,
            Err(_) => Acl::Unknown(REFUSED),
        };
        (state(access), state(default))
    }
}

fn value(fd: BorrowedFd<'_>, name: &[u8], limit: usize) -> Result<Option<Vec<u8>>, u8> {
    read_value(fd, name, limit, platform::get(fd, name, &mut []))
}

fn read_value(
    fd: BorrowedFd<'_>,
    name: &[u8],
    limit: usize,
    size: io::Result<usize>,
) -> Result<Option<Vec<u8>>, u8> {
    let size = match size {
        Ok(size) if size <= limit => size,
        Ok(_) => return Err(LIMIT),
        Err(err) if platform::no_data(&err) => return Ok(None),
        Err(err) => return Err(reason(&err)),
    };
    let mut buf = vec![0; size + 1];
    match platform::get(fd, name, &mut buf) {
        Ok(got) if got == size => {
            buf.truncate(got);
            Ok(Some(buf))
        }
        Ok(_) => Err(UNSTABLE),
        Err(err) if platform::no_data(&err) || err.raw_os_error() == Some(libc::ERANGE) => {
            Err(UNSTABLE)
        }
        Err(err) => Err(reason(&err)),
    }
}

fn reason(err: &io::Error) -> u8 {
    match err.raw_os_error() {
        Some(libc::ERANGE | libc::E2BIG) => LIMIT,
        Some(libc::EAGAIN) => UNSTABLE,
        _ => REFUSED,
    }
}
