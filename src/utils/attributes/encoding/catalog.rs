//! Typed attribute items in the working catalog.

use super::{
    INLINE, MACOS_ACL, MAX_ENCODED, NFS4_ACL, POSIX_ACCESS, POSIX_DEFAULT, PROTECTED, XATTR,
    encode, members, staged_name,
};
use crate::utils::attributes::{policy, posix, resource::Staged};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;

pub(crate) struct Item<'a> {
    pub kind: u8,
    pub name: &'a [u8],
    pub size: u64,
    pub value: Option<&'a [u8]>,
}

pub(crate) fn read(data: &[u8]) -> Result<Vec<Item<'_>>> {
    ensure!(data.len() <= MAX_ENCODED, "Attribute set exceeds its limit");
    let mut rest = data;
    let count = usize::try_from(u32::from_be_bytes(take_word(&mut rest)?))?;
    ensure!(
        count != 0 && count <= rest.len() / 13,
        "Invalid attribute item count"
    );
    let mut items = Vec::with_capacity(count);
    let mut previous = None;
    for _ in 0..count {
        let ([kind], tail) = rest
            .split_first_chunk::<1>()
            .context("Short attribute type")?;
        rest = tail;
        let name_len = usize::try_from(u32::from_be_bytes(take_word(&mut rest)?))?;
        let size = u64::from_be_bytes(take_word(&mut rest)?);
        let (name, tail) = rest
            .split_at_checked(name_len)
            .context("Short attribute name")?;
        rest = tail;
        let value = if size <= INLINE as u64 {
            let (value, tail) = rest
                .split_at_checked(usize::try_from(size)?)
                .context("Short inline attribute value")?;
            rest = tail;
            Some(value)
        } else {
            None
        };
        ensure!(
            previous.is_none_or(|before| before < (*kind, name)),
            "Attribute items are out of order"
        );
        previous = Some((*kind, name));
        items.push(Item {
            kind: *kind,
            name,
            size,
            value,
        });
    }
    ensure!(rest.is_empty(), "Unexpected bytes after attribute items");
    Ok(items)
}

fn take_word<const N: usize>(data: &mut &[u8]) -> Result<[u8; N]> {
    let (word, tail) = data
        .split_first_chunk::<N>()
        .context("Short attribute item length")?;
    *data = tail;
    Ok(*word)
}

pub(crate) fn write(items: &[Item<'_>]) -> Result<Vec<u8>> {
    let mut data = u32::try_from(items.len())?.to_be_bytes().to_vec();
    for item in items {
        data.push(item.kind);
        data.extend(u32::try_from(item.name.len())?.to_be_bytes());
        data.extend(item.size.to_be_bytes());
        data.extend(item.name);
        if let Some(value) = item.value {
            data.extend(value);
        }
    }
    ensure!(data.len() <= MAX_ENCODED, "Attribute set exceeds its limit");
    Ok(data)
}

/// Convert a captured set into typed items before interning it.
#[cfg(test)]
pub(crate) fn captured(
    data: &[u8],
    mut indirect: impl FnMut(u32, &[u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    captured_items(
        super::check(data)?.0,
        Some(data),
        &BTreeMap::new(),
        |index, bytes, _| indirect(index, bytes.context("Missing captured value")?),
    )
}

pub(crate) fn captured_items(
    system: u8,
    data: Option<&[u8]>,
    staged: &BTreeMap<Vec<u8>, Staged>,
    mut indirect: impl FnMut(u32, Option<&[u8]>, Option<&Staged>) -> Result<()>,
) -> Result<Vec<u8>> {
    if let Some(data) = data {
        ensure!(
            super::check(data)?.0 == system,
            "Capture system disagrees with its items"
        );
    }
    // Ordinary names returned from the FreeBSD user namespace are unqualified.
    // Protected names include their system namespace in both encodings.
    let name_in_catalog = |name: &'_ [u8]| {
        if system == policy::FREEBSD {
            [b"user.", name].concat()
        } else {
            name.to_vec()
        }
    };
    let captured: Vec<_> = data
        .into_iter()
        .flat_map(members)
        .map(|(kind, name, value)| {
            let name = if kind == XATTR {
                name_in_catalog(name)
            } else {
                name.to_vec()
            };
            (kind, name, value)
        })
        .collect();
    let indirect_names: Vec<_> = staged
        .iter()
        .map(|(key, value)| {
            let (kind, name) = staged_name(key);
            let name = if kind == XATTR {
                name_in_catalog(name)
            } else {
                name.to_vec()
            };
            (kind, name, value)
        })
        .collect();
    let mut items: Vec<_> = captured
        .iter()
        .map(|(kind, name, value)| {
            (
                Item {
                    kind: *kind,
                    name,
                    size: value.len() as u64,
                    value: Some(value),
                },
                None,
            )
        })
        .chain(indirect_names.iter().map(|(kind, name, value)| {
            (
                Item {
                    kind: *kind,
                    name,
                    size: value.size,
                    value: None,
                },
                Some(*value),
            )
        }))
        .collect();
    items.sort_unstable_by_key(|(item, _)| (item.kind, item.name));
    let items = items
        .into_iter()
        .enumerate()
        .map(|(index, (mut item, staged))| {
            if item.size > INLINE as u64 {
                indirect(u32::try_from(index)?, item.value.take(), staged)?;
            }
            Ok(item)
        })
        .collect::<Result<Vec<_>>>()?;
    write(&items)
}

type Omitted = Vec<(u8, Vec<u8>)>;

/// Convert supported items to the input for the native restore. A missing value
/// or an unsupported item is reported while the other items are still applied.
pub(crate) fn native<'a>(
    items: &'a [Item<'a>],
    system: u8,
    mode: u32,
) -> (Option<Vec<u8>>, Omitted) {
    let mut supported = Vec::new();
    let mut omitted = Vec::new();
    for item in items.iter().filter(|item| item.value.is_some()) {
        let name = native_name(item, system).filter(|_| match item.kind {
            POSIX_ACCESS => item.value.and_then(posix::mode) == Some(mode & 0o777),
            POSIX_DEFAULT => valid_posix(item),
            _ => true,
        });
        if let (Some(name), Some(bytes)) = (name, item.value) {
            supported.push((item.kind, name, bytes));
            if system != super::super::SYSTEM {
                omitted.push((item.kind, item.name.to_vec()));
            }
        } else {
            omitted.push((item.kind, item.name.to_vec()));
        }
    }
    supported.sort_unstable_by_key(|(kind, name, _)| (*kind, *name));
    (encode(system, supported.into_iter()), omitted)
}

#[cfg(test)]
#[test]
fn freebsd_uses_the_native_namespace_even_for_a_name_that_starts_with_system() -> Result<()> {
    let native_names = [
        (XATTR, b"note".as_slice(), b"x".as_slice()),
        (XATTR, b"system.note", b"y"),
    ];
    let captured = encode(policy::FREEBSD, native_names.into_iter()).context("Capture")?;
    let data = self::captured(&captured, |_, _| unreachable!())?;
    let items = read(&data)?;
    assert_eq!(
        items
            .iter()
            .map(|item| (item.kind, item.name))
            .collect::<Vec<_>>(),
        [
            (1, b"user.note".as_slice()),
            (1, b"user.system.note".as_slice())
        ]
    );
    let (bytes, _) = native(&items, policy::FREEBSD, 0);
    assert_eq!(bytes, Some(captured));
    Ok(())
}

#[cfg(test)]
#[test]
fn whole_lists_use_only_the_systems_that_store_their_kind() {
    for (kind, systems) in [
        (NFS4_ACL, [true, false, true]),
        (MACOS_ACL, [false, true, false]),
    ] {
        let item = Item {
            kind,
            name: b"",
            size: 0,
            value: None,
        };
        for (system, expected) in [policy::LINUX, policy::MACOS, policy::FREEBSD]
            .into_iter()
            .zip(systems)
        {
            assert_eq!(native_name(&item, system).is_some(), expected);
        }
    }
}

pub(crate) fn native_name<'a>(item: &Item<'a>, system: u8) -> Option<&'a [u8]> {
    match (item.kind, system, item.name) {
        (XATTR, policy::FREEBSD, name) => name
            .strip_prefix(b"user.")
            .filter(|name| policy::classify(system, name) == policy::Name::Plain),
        (XATTR, _, name) if policy::classify(system, name) == policy::Name::Plain => Some(name),
        (PROTECTED, _, name)
            if policy::protected(system, name) == policy::Name::Protected
                && (name != policy::CAPABILITY_NAME
                    || item.value.is_some_and(policy::portable_capability)) =>
        {
            Some(name)
        }
        (POSIX_ACCESS | POSIX_DEFAULT, policy::LINUX | policy::FREEBSD, []) => Some(&[]),
        (NFS4_ACL, policy::LINUX | policy::FREEBSD, []) | (MACOS_ACL, policy::MACOS, []) => {
            Some(&[])
        }
        _ => None,
    }
}

/// Whether the item describes the access of everybody, whatever its form.
pub(crate) fn access_acl(item: &Item<'_>) -> bool {
    item.kind == POSIX_ACCESS || denying_acl(item)
}

/// Whether the item is an ACL whose denials no mode can express.
pub(crate) fn denying_acl(item: &Item<'_>) -> bool {
    matches!(item.kind, NFS4_ACL | MACOS_ACL)
}

fn valid_posix(item: &Item<'_>) -> bool {
    item.value.and_then(posix::mode).is_some()
}

pub(crate) fn access_mode(items: &[Item<'_>]) -> Option<u32> {
    items
        .iter()
        .find(|item| item.kind == POSIX_ACCESS && item.name.is_empty())?
        .value
        .and_then(posix::mode)
}

#[cfg(test)]
#[test]
fn xfs_acl_aliases_cannot_be_restored_as_protected_attributes() -> Result<()> {
    let names = [
        b"trusted.SGI_ACL_DEFAULT".as_slice(),
        b"trusted.SGI_ACL_FILE",
    ];
    let items = names.map(|name| Item {
        kind: PROTECTED,
        name,
        size: 1,
        value: Some(b"x"),
    });
    let data = write(&items)?;
    let items = read(&data)?;
    let (restored, omitted) = native(&items, policy::LINUX, 0o640);
    assert!(restored.is_none());
    assert_eq!(omitted, names.map(|name| (PROTECTED, name.to_vec())));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn observed(items: &[Item<'_>]) -> (Option<u32>, bool) {
    (
        access_mode(items),
        items
            .iter()
            .any(|item| item.kind == POSIX_DEFAULT && valid_posix(item)),
    )
}

#[test]
fn protected_and_user_names_keep_distinct_types_and_namespaces() -> Result<()> {
    let set = [
        (XATTR, b"system.note".as_slice(), b"user value".as_slice()),
        (PROTECTED, b"system.note", b"system value"),
    ];
    let captured = encode(policy::FREEBSD, set.into_iter()).context("capture")?;
    let data = self::captured(&captured, |_, _| unreachable!())?;
    let items = read(&data)?;
    assert_eq!(
        items
            .iter()
            .map(|i| (i.kind, i.name, i.value))
            .collect::<Vec<_>>(),
        [
            (
                XATTR,
                b"user.system.note".as_slice(),
                Some(b"user value".as_slice())
            ),
            (
                PROTECTED,
                b"system.note".as_slice(),
                Some(b"system value".as_slice())
            ),
        ],
    );
    let (native, _) = native(&items, policy::FREEBSD, 0);
    assert_eq!(native, Some(captured));
    assert_eq!(
        items
            .iter()
            .map(|item| native_name(item, policy::LINUX))
            .collect::<Vec<_>>(),
        [Some(b"user.system.note".as_slice()), None],
    );
    Ok(())
}

#[test]
fn protected_indirect_items_keep_their_type_and_value_reference() -> Result<()> {
    let value = vec![7; INLINE + 1];
    let captured = encode(
        policy::FREEBSD,
        [(PROTECTED, b"system.archive".as_slice(), value.as_slice())].into_iter(),
    )
    .context("capture")?;
    let data = self::captured(&captured, |index, bytes| {
        assert_eq!(index, 0);
        assert_eq!(bytes, value);
        Ok(())
    })?;
    let items = read(&data)?;
    let [item] = items.as_slice() else {
        anyhow::bail!("expected one item")
    };
    assert_eq!(item.kind, PROTECTED);
    assert!(item.value.is_none());
    assert_eq!(
        native_name(item, policy::FREEBSD),
        Some(b"system.archive".as_slice())
    );
    assert_eq!(item.size, value.len() as u64);
    Ok(())
}
