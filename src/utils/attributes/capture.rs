//! The stability bracket and the byte/name budgets of one look.

use super::{
    ABSENT, ACL_KIND, CAPABILITY, COMPLETE, INCOMPLETE, LIMIT, OTHER, RECORDED, REFUSED, Snapshot,
    State, UNKNOWN, UNSTABLE, acl_items,
    encoding::{
        self, INDIRECT_BYTES, INLINE, ITEM_HEADER, MACOS_ACL, MAX_ENCODED, NFS4_ACL, POSIX_ACCESS,
        POSIX_DEFAULT, VALUE, XATTR, item_length,
    },
    nfs4, platform,
    policy::{self, Name},
    posix, resource,
};
use crate::utils::{hash::BlobDigest, stat::Observed};
use std::{collections::BTreeMap, io, io::Read, os::fd::BorrowedFd, sync::Arc};

#[cfg(all(test, any(target_os = "macos", target_os = "freebsd")))]
mod native_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;

#[derive(Eq, PartialEq)]
pub(super) enum Acl {
    Absent,
    /// The type of the item and its value.
    Found(u8, Vec<u8>),
    Unsupported,
    Unknown(u8),
}

impl Acl {
    fn of(kind: u8, read: Result<Option<Vec<u8>>, u8>) -> Self {
        match read {
            Ok(None) => Self::Absent,
            Ok(Some(value)) => Self::Found(kind, value),
            Err(bit) => Self::Unknown(bit),
        }
    }
}

#[derive(Default, Eq, PartialEq)]
pub(super) struct Plain {
    kept: BTreeMap<Vec<u8>, Vec<u8>>,
    acls: BTreeMap<u8, Vec<u8>>,
    indirect: BTreeMap<Vec<u8>, Indirect>,
    missing: u8,
    ignored: bool,
    unsupported: bool,
    nfs4: Option<Acl>,
    /// The names could not be listed.
    unlisted: bool,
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

/// Take over an `NFSv4` ACL that says more than the mode does, and return the
/// bits of what is missing without it.
fn listed_nfs4(listed: Option<Acl>, access: &mut Acl, mode: u32, directory: bool) -> u8 {
    match listed {
        None => 0,
        Some(Acl::Found(_, bytes)) if nfs4::mode_only(&bytes, mode, directory) => 0,
        Some(Acl::Found(kind, bytes))
            if matches!(access, Acl::Absent | Acl::Unsupported)
                && acl_items::nfs4(&bytes).is_some() =>
        {
            *access = Acl::Found(kind, bytes);
            0
        }
        Some(Acl::Found(..)) => ACL_KIND,
        Some(Acl::Absent | Acl::Unsupported) => ACL_KIND | UNSTABLE,
        Some(Acl::Unknown(bit)) => ACL_KIND | bit,
    }
}

fn assemble(
    mut plain: Plain,
    (mut access, default): (Acl, Acl),
    expected: Observed,
    directory: bool,
    record_access: bool,
) -> Snapshot {
    let attrs_missing = plain.missing;
    // A name that nothing listed and that cannot be read takes nothing from an
    // ACL that was read.
    let nfs4 = plain.nfs4.take().filter(|acl| {
        !(plain.unlisted && matches!((acl, &access), (Acl::Unknown(_), Acl::Found(..))))
    });
    let nfs4_missing = listed_nfs4(nfs4, &mut access, expected.attributes.mode, directory);
    let listed_acl_missing = (plain.missing & ACL_KIND) | nfs4_missing;
    plain.missing |= listed_acl_missing;
    let mut state = |acl, confirmed| match acl {
        Acl::Absent => (ABSENT, State::Absent),
        // There are no restorable bytes on this filesystem.
        Acl::Unsupported => (ABSENT, State::Unsupported),
        Acl::Found(kind, mut value) => {
            let valid = match kind {
                POSIX_ACCESS | POSIX_DEFAULT => {
                    posix::sort_named(&mut value);
                    posix::mode(&value).is_some_and(|mode| {
                        kind == POSIX_DEFAULT || mode == expected.attributes.mode & 0o777
                    })
                }
                NFS4_ACL => acl_items::nfs4(&value).is_some(),
                MACOS_ACL => acl_items::macos(&value),
                _ => false,
            };
            if confirmed && valid {
                plain.acls.insert(kind, value);
                (RECORDED, State::Present)
            } else if !confirmed {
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
        if listed_acl_missing != 0
            && !matches!(access, Acl::Unknown(bit) if bit & (REFUSED | UNSTABLE) != 0)
        {
            Acl::Unknown(listed_acl_missing)
        } else {
            access
        },
        record_access,
    );
    let (default, default_state) = if directory {
        state(default, true)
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
    let data = encoded(&plain).map(Arc::new);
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

fn encoded(plain: &Plain) -> Option<Vec<u8>> {
    let attributes = plain
        .kept
        .iter()
        .map(|(name, value)| (XATTR, name.as_slice(), value.as_slice()));
    let acls = plain
        .acls
        .iter()
        .map(|(kind, value)| (*kind, &[][..], value.as_slice()));
    encoding::encode(platform::SYSTEM, attributes.chain(acls))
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
            .map(|(name, value)| item_length(platform::SYSTEM, name, value.len()))
            .sum::<usize>()
        + plain
            .acls
            .values()
            .map(|value| ITEM_HEADER + value.len())
            .sum::<usize>();
    while size > MAX_ENCODED {
        let last = plain.kept.last_key_value().map(|(name, _)| name);
        if let Some((name, _)) = plain.indirect.last_key_value()
            && last.is_none_or(|last| last < name)
        {
            size -= item_length(platform::SYSTEM, name, 0);
            plain.indirect.pop_last();
        } else if let Some(last) = last.cloned() {
            if let Some(value) = plain.kept.remove(&last) {
                size -= item_length(platform::SYSTEM, &last, value.len());
            }
        } else {
            break;
        }
        *attrs_missing |= LIMIT;
    }
    if !plain.indirect.is_empty() || !plain.kept.is_empty() {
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
        Err(err) => unlisted(&err, own_nfs4(fd)),
    }
}

/// The `NFSv4` ACL that Linux gives by name, also where it lists no names.
/// Elsewhere the name is one that anybody can give to a file.
fn own_nfs4(fd: BorrowedFd<'_>) -> Option<Acl> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let size = platform::get(fd, nfs4::NAME, &mut []);
    if let Err(err) = &size
        && (platform::unsupported(err) || platform::no_data(err))
    {
        return None;
    }
    Some(Acl::of(NFS4_ACL, read_value(fd, nfs4::NAME, VALUE, size)))
}

fn unlisted(err: &io::Error, nfs4: Option<Acl>) -> Plain {
    let unsupported = platform::unsupported(err);
    Plain {
        missing: if unsupported { 0 } else { reason(err) },
        unsupported,
        nfs4,
        unlisted: true,
        ..Plain::default()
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
                plain.nfs4 = Some(Acl::of(
                    NFS4_ACL,
                    read(name, VALUE, staged.as_deref_mut()).map(|value| match value {
                        Some(PlainValue::Bytes(bytes)) => Some(bytes),
                        _ => None,
                    }),
                ));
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
    Acl::of(NFS4_ACL, value(fd, nfs4::NAME, VALUE))
}

pub(super) fn acls(fd: BorrowedFd<'_>, directory: bool) -> (Acl, Acl) {
    #[cfg(target_os = "linux")]
    {
        let read = |kind, name| match platform::get(fd, name, &mut []) {
            Err(err) if platform::unsupported(&err) => Acl::Unsupported,
            size => Acl::of(kind, read_value(fd, name, VALUE, size)),
        };
        (
            read(POSIX_ACCESS, posix::ACCESS),
            if directory {
                read(POSIX_DEFAULT, posix::DEFAULT)
            } else {
                Acl::Absent
            },
        )
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let (access, default) = platform::acls(fd, directory);
        let state = |found: io::Result<platform::Found>| match found {
            Ok(None) => Acl::Absent,
            Ok(Some((kind, Some(value)))) if value.len() <= VALUE => Acl::Found(kind, value),
            Ok(Some((_, Some(_)))) => Acl::Unknown(LIMIT),
            // It holds something the stored form has no place for.
            Ok(Some((_, None))) => Acl::Unknown(ACL_KIND),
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
