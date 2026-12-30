//! The stability bracket and the byte/name budgets of one look.

use super::{
    ABSENT, ACL_KIND, CAPABILITY, COMPLETE, INCOMPLETE, LIMIT, OTHER, RECORDED, REFUSED, Snapshot,
    State, UNKNOWN, UNSTABLE,
    encoding::{self, INDIRECT_BYTES, INLINE, MAX_ENCODED, VALUE, item_length},
    nfs4, platform,
    policy::{self, Name},
    posix, resource,
};
use crate::utils::{hash::BlobDigest, stat::Observed};
use std::{collections::BTreeMap, io, io::Read, os::fd::BorrowedFd, sync::Arc};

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
    indirect: BTreeMap<Vec<u8>, Indirect>,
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
    let attrs_missing = plain.missing;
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
    let mut attrs_missing = attrs_missing;
    let attrs_state = finish_plain(&mut plain, &mut attrs_missing);
    plain.missing |= attrs_missing;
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
        indirect: plain
            .indirect
            .into_iter()
            .filter_map(|(name, value)| match value {
                Indirect::Staged(value) => Some((name, value)),
                Indirect::Preview(_) => None,
            })
            .collect(),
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

fn finish_plain(plain: &mut Plain, attrs_missing: &mut u8) -> State {
    let mut size = 4
        + plain
            .indirect
            .keys()
            .map(|name| item_length(platform::SYSTEM, name, 0))
            .sum::<usize>()
        + plain
            .kept
            .iter()
            .map(|(name, value)| stored_length(name, value))
            .sum::<usize>();
    while size > MAX_ENCODED {
        let last = plain
            .kept
            .keys()
            .rev()
            .find(|name| policy::classify(platform::SYSTEM, name) == Name::Plain);
        if let Some((name, _)) = plain.indirect.last_key_value()
            && last.is_none_or(|last| last < name)
        {
            size -= item_length(platform::SYSTEM, name, 0);
            plain.indirect.pop_last();
        } else if let Some(last) = last.cloned() {
            if let Some(value) = plain.kept.remove(&last) {
                size -= stored_length(&last, &value);
            }
        } else {
            break;
        }
        *attrs_missing |= LIMIT;
    }
    if !plain.indirect.is_empty()
        || plain
            .kept
            .keys()
            .any(|name| policy::classify(platform::SYSTEM, name) == Name::Plain)
    {
        State::Present
    } else if *attrs_missing & (REFUSED | UNSTABLE) != 0 {
        State::Unreadable
    } else if plain.ignored || *attrs_missing & (LIMIT | CAPABILITY | OTHER) != 0 {
        State::Omitted
    } else if plain.unsupported {
        State::Unsupported
    } else {
        State::Absent
    }
}

fn stored_length(name: &[u8], value: &[u8]) -> usize {
    let name = if matches!(
        policy::classify(platform::SYSTEM, name),
        Name::Access | Name::Default
    ) {
        &[][..]
    } else {
        name
    };
    item_length(platform::SYSTEM, name, value.len())
}

pub(super) fn plain(fd: BorrowedFd<'_>, scratch: Option<&crate::storage::spool::Scratch>) -> Plain {
    let open = scratch.map(|scratch| move || scratch.file());
    let mut staged = open.as_ref().map(|open| resource::Capture::new(open));
    match platform::with_names(fd, |names| {
        read_values(Ok(names), staged.as_mut(), |name, limit, staged| {
            let size = platform::get(fd, name, &mut []);
            if resource::native(name)
                && let Ok(size) = size
                && size > INLINE
            {
                return read_resource(staged, resource::reader(fd, size as u64), size, || {
                    platform::get(fd, name, &mut [])
                });
            }
            read_value(fd, name, limit, size).map(|value| value.map(PlainValue::Bytes))
        })
    }) {
        Ok(plain) => plain,
        Err(err) if platform::unsupported(&err) => Plain {
            unsupported: true,
            ..Plain::default()
        },
        Err(err) => Plain {
            missing: reason(&err),
            ..Plain::default()
        },
    }
}

fn read_resource(
    staged: Option<&mut resource::Capture<'_>>,
    read: impl Read,
    size: usize,
    after: impl FnOnce() -> io::Result<usize>,
) -> Result<Option<PlainValue>, u8> {
    let value = indirect(staged, read, size as u64)?;
    if after().map_err(|err| reason(&err))? != size {
        return Err(UNSTABLE);
    }
    Ok(Some(PlainValue::Indirect(value)))
}

#[test]
fn preview_checks_large_values_without_opening_scratch() {
    let data = vec![1; 3 * resource::BLOCK];
    let name = b"user.large".as_slice();
    for resource in [true, false] {
        for readable in [true, false] {
            let bytes = if readable { data.as_slice() } else { &[] };
            let plain = read_values(Ok(vec![name]), None, |_, limit, staged| {
                assert!(data.len() <= limit);
                if resource {
                    read_resource(staged, bytes, data.len(), || Ok(data.len()))
                } else {
                    read_sized(limit, Ok(data.len()), |buffer| {
                        let (target, _) = buffer.split_at_mut(bytes.len());
                        target.copy_from_slice(bytes);
                        Ok(bytes.len())
                    })
                    .map(|value| value.map(PlainValue::Bytes))
                }
            });
            let look = assemble(
                plain,
                (Acl::Absent, Acl::Absent),
                Observed::default(),
                false,
                true,
            );
            if readable {
                assert_eq!(look.missing, 0);
                assert_eq!(look.attrs_state, State::Present);
                assert!(look.indirect.is_empty());
            } else {
                assert_ne!(look.missing, 0);
            }
        }
    }
}

#[derive(Eq, PartialEq)]
enum Indirect {
    Staged(resource::Staged),
    Preview(BlobDigest),
}

fn indirect(
    staged: Option<&mut resource::Capture<'_>>,
    read: impl Read,
    size: u64,
) -> Result<Indirect, u8> {
    match staged {
        Some(staged) => staged.store(read, size).map(Indirect::Staged),
        None => resource::preview(read, size).map(Indirect::Preview),
    }
    .map_err(|err| reason(&err))
}

#[cfg(all(test, target_os = "linux"))]
fn read_plain(
    names: Result<Vec<&[u8]>, u8>,
    mut read: impl FnMut(&[u8], usize) -> Result<Option<Vec<u8>>, u8>,
) -> Plain {
    read_values(
        names,
        Some(&mut resource::Capture::new(&tempfile::tempfile)),
        |name, limit, _| read(name, limit).map(|value| value.map(PlainValue::Bytes)),
    )
}

/// Run capture against descriptor-style reads on volumes that cannot store
/// the large inputs used by the portable end-to-end tests.
#[cfg(test)]
pub(super) fn with_test_values(values: &[(&[u8], &[u8])]) -> Snapshot {
    let plain = read_values(
        Ok(values.iter().map(|(name, _)| *name).collect()),
        Some(&mut resource::Capture::new(&tempfile::tempfile)),
        |name, limit, _| {
            let bytes = values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, bytes)| *bytes)
                .ok_or(REFUSED)?;
            read_sized(limit, Ok(bytes.len()), |buffer| {
                let (target, _) = buffer.split_at_mut(bytes.len());
                target.copy_from_slice(bytes);
                Ok(bytes.len())
            })
            .map(|value| value.map(PlainValue::Bytes))
        },
    );
    assemble(
        plain,
        (Acl::Absent, Acl::Absent),
        Observed::default(),
        false,
        true,
    )
}

enum PlainValue {
    Bytes(Vec<u8>),
    Indirect(Indirect),
}

fn read_values(
    names: Result<Vec<&[u8]>, u8>,
    mut staged: Option<&mut resource::Capture<'_>>,
    mut read: impl FnMut(
        &[u8],
        usize,
        Option<&mut resource::Capture<'_>>,
    ) -> Result<Option<PlainValue>, u8>,
) -> Plain {
    let mut plain = Plain::default();
    let names = match names {
        Ok(names) => names,
        Err(bit) => {
            plain.missing = bit;
            return plain;
        }
    };
    let mut remaining = MAX_ENCODED - 4;
    for name in names {
        match policy::classify(platform::SYSTEM, name) {
            Name::Ignore => plain.ignored = true,
            Name::Access | Name::Default => (),
            Name::Nfs4 => {
                plain.nfs4 = Some(Acl::from(read(name, VALUE, staged.as_deref_mut()).map(
                    |value| match value {
                        Some(PlainValue::Bytes(bytes)) => Some(bytes),
                        _ => None,
                    },
                )));
            }
            Name::Excluded(bit) => plain.missing |= bit,
            Name::Plain => {
                let header = item_length(platform::SYSTEM, name, 0);
                if remaining < header {
                    plain.missing |= LIMIT;
                    remaining = 0;
                    continue;
                }
                let value =
                    read(name, INDIRECT_BYTES, staged.as_deref_mut()).and_then(
                        |value| match value {
                            Some(PlainValue::Bytes(bytes)) if bytes.len() > INLINE => indirect(
                                staged.as_deref_mut(),
                                bytes.as_slice(),
                                bytes.len() as u64,
                            )
                            .map(|value| Some(PlainValue::Indirect(value))),
                            other => Ok(other),
                        },
                    );
                match value {
                    Ok(Some(PlainValue::Bytes(value))) => {
                        let length = item_length(platform::SYSTEM, name, value.len());
                        if length > remaining {
                            plain.missing |= LIMIT;
                            remaining = 0;
                            continue;
                        }
                        remaining -= length;
                        plain.kept.insert(name.to_vec(), value);
                    }
                    Ok(Some(PlainValue::Indirect(value))) => {
                        remaining -= header;
                        plain.indirect.insert(name.to_vec(), value);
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
    read_sized(limit, size, |buf| platform::get(fd, name, buf))
}

fn read_sized(
    limit: usize,
    size: io::Result<usize>,
    get: impl FnOnce(&mut [u8]) -> io::Result<usize>,
) -> Result<Option<Vec<u8>>, u8> {
    let size = match size {
        Ok(size) if size <= limit => size,
        Ok(_) => return Err(LIMIT),
        Err(err) if platform::no_data(&err) => return Ok(None),
        Err(err) => return Err(reason(&err)),
    };
    let mut buf = vec![0; size + 1];
    match get(&mut buf) {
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
