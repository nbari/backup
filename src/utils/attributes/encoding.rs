//! Version 1: format, system, then sorted (u8 type, u8 name length,
//! little-endian u32 value length, name, value) records. The types are those
//! of the catalog's items, so an ACL is never told from an attribute by its
//! name. Empty sets have no encoding.

use super::{acl_items, policy, posix};
use anyhow::{Context, Result, ensure};

pub(crate) mod catalog;

/// The types of the catalog's attribute items.
pub(crate) const XATTR: u8 = 1;
pub(crate) const POSIX_ACCESS: u8 = 2;
pub(crate) const POSIX_DEFAULT: u8 = 3;
pub(crate) const NFS4_ACL: u8 = 4;
pub(crate) const MACOS_ACL: u8 = 5;
pub(crate) const PROTECTED: u8 = 6;

pub(crate) const INLINE: usize = 64 * 1024;
pub(crate) const VALUE: usize = 64 * 1024;
pub(crate) const MAX_ENCODED: usize = 8 * 1024 * 1024;
// Native descriptor APIs transfer a whole attribute at a time. Limit the
// payload buffers independently of the catalog's encoded size.
pub(crate) const INDIRECT_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_NATIVE: usize = MAX_ENCODED + INDIRECT_BYTES;
pub(super) const NAME_LIST: usize = MAX_ENCODED;
pub(super) const ITEM_HEADER: usize = 13;

pub(super) fn item_length(system: u8, kind: u8, name: &[u8], value_len: usize) -> usize {
    ITEM_HEADER
        + name.len()
        + usize::from(system == policy::FREEBSD && kind == XATTR) * b"user.".len()
        + if value_len <= INLINE { value_len } else { 0 }
}

/// Staged keys share the existing map with ordinary names. Native names
/// cannot contain NUL, including on FreeBSD where both namespaces may use
/// the same suffix.
pub(super) fn staged_key(kind: u8, name: Vec<u8>) -> Vec<u8> {
    if kind == PROTECTED {
        [&[0], name.as_slice()].concat()
    } else {
        name
    }
}

pub(super) fn staged_name(key: &[u8]) -> (u8, &[u8]) {
    key.strip_prefix(&[0])
        .map_or((XATTR, key), |name| (PROTECTED, name))
}

struct Record<'a> {
    kind: u8,
    name: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Borrow the members of a set after `check` has validated the whole encoding.
pub(super) fn members(data: &[u8]) -> impl Iterator<Item = (u8, &[u8], &[u8])> + Clone {
    let mut rest = data.get(2..).unwrap_or_default();
    std::iter::from_fn(move || {
        let next = record(rest).ok()?;
        rest = next.rest;
        Some((next.kind, next.name, next.value))
    })
}

fn record(data: &[u8]) -> Result<Record<'_>> {
    let (&[kind, len], tail) = data
        .split_first_chunk::<2>()
        .context("Missing attribute type or name length")?;
    let (size, tail) = tail
        .split_first_chunk::<4>()
        .context("Missing attribute value length")?;
    let size = usize::try_from(u32::from_le_bytes(*size))?;
    ensure!(
        size <= INDIRECT_BYTES,
        "Attribute value exceeds its native buffer limit"
    );
    let (name, tail) = tail
        .split_at_checked(usize::from(len))
        .context("Short attribute name")?;
    let (value, rest) = tail
        .split_at_checked(size)
        .context("Short attribute value")?;
    Ok(Record {
        kind,
        name,
        value,
        rest,
    })
}

pub(super) fn encode<'a>(
    system: u8,
    names: impl Iterator<Item = (u8, &'a [u8], &'a [u8])> + Clone,
) -> Option<Vec<u8>> {
    let bytes = names
        .clone()
        .map(|(_, name, value)| 6 + name.len() + value.len())
        .sum::<usize>();
    if bytes == 0 {
        return None;
    }
    let mut data = Vec::with_capacity(bytes + 2);
    data.extend([1, system]);
    for (kind, name, value) in names {
        data.push(kind);
        data.push(u8::try_from(name.len()).ok()?);
        data.extend(u32::try_from(value.len()).ok()?.to_le_bytes());
        data.extend_from_slice(name);
        data.extend_from_slice(value);
    }
    Some(data)
}

/// Check without copying any names or values out of the bounded input.
pub(crate) fn check(data: &[u8]) -> Result<(u8, Option<u32>, bool)> {
    let ([1, system], mut rest) = data.split_at_checked(2).context("Short attribute set")? else {
        anyhow::bail!("Unsupported attribute set format");
    };
    ensure!(
        !rest.is_empty() && data.len() <= MAX_NATIVE,
        "Invalid attribute set length"
    );
    let (mut access, mut default) = (None, false);
    let mut previous: Option<(u8, &[u8])> = None;
    while !rest.is_empty() {
        let Record {
            kind,
            name,
            value,
            rest: next,
        } = record(rest)?;
        ensure!(
            previous.is_none_or(|before| before < (kind, name)),
            "Attribute names are not strictly sorted"
        );
        previous = Some((kind, name));
        rest = next;
        ensure!(!name.contains(&0), "NUL in attribute name");
        match (kind, *system, name) {
            (POSIX_ACCESS, policy::LINUX | policy::FREEBSD, []) => {
                access = Some(posix::mode(value).context("Invalid access ACL")?);
            }
            (POSIX_DEFAULT, policy::LINUX | policy::FREEBSD, []) => {
                ensure!(posix::mode(value).is_some(), "Invalid default ACL");
                default = true;
            }
            (NFS4_ACL, policy::LINUX | policy::FREEBSD, []) => {
                ensure!(acl_items::nfs4(value).is_some(), "Invalid NFSv4 ACL");
            }
            (MACOS_ACL, policy::MACOS, []) => {
                ensure!(acl_items::macos(value), "Invalid macOS ACL");
            }
            (XATTR, policy::MACOS | policy::FREEBSD, [_, ..])
            | (XATTR, policy::LINUX, [b'u', b's', b'e', b'r', b'.', _, ..]) => (),
            (PROTECTED, system, name)
                if policy::protected(system, name) == policy::Name::Protected
                    && (name != policy::CAPABILITY_NAME || policy::portable_capability(value)) => {}
            _ => anyhow::bail!("Forbidden name in attribute set"),
        }
    }
    Ok((*system, access, default))
}

#[cfg(test)]
pub(crate) fn test_snapshot(name: &[u8], value: &[u8]) -> super::Snapshot {
    super::Snapshot {
        data: encode(super::SYSTEM, std::iter::once((XATTR, name, value))).map(std::sync::Arc::new),
        indirect: std::collections::BTreeMap::new(),
        state: super::COMPLETE,
        missing: 0,
        system: super::SYSTEM,
        access: super::ABSENT,
        default: 0,
        attrs_state: super::State::Present,
        acl_state: super::State::Absent,
    }
}

/// An ACL that cannot be given on the ordinary test volume.
#[cfg(test)]
pub(crate) fn test_denying_snapshot() -> super::Snapshot {
    let mut snapshot = test_snapshot(b"", b"");
    let (kind, value) = if super::SYSTEM == policy::MACOS {
        // The stored form allows more entries than the native call takes.
        let count = 129_u32;
        let mut value = [0_u32.to_be_bytes(), count.to_be_bytes()].concat();
        let deny = [0xabcd_efab_u32, 0xcdef_abcd, 0xefab_cdef, 0x0c, 2, 0x04]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        for _ in 0..count {
            value.extend(&deny);
        }
        (MACOS_ACL, value)
    } else {
        let mut value = [2_u32, 1, 0, 0x06, 5]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        value.extend(b"12345\0\0\0");
        value.extend(
            [0_u32, 0, 0x001e_019f, 6]
                .into_iter()
                .flat_map(u32::to_be_bytes),
        );
        value.extend(b"OWNER@\0\0");
        (NFS4_ACL, value)
    };
    snapshot.data = encode(
        super::SYSTEM,
        std::iter::once((kind, &[][..], value.as_slice())),
    )
    .map(std::sync::Arc::new);
    snapshot.access = super::RECORDED;
    snapshot.attrs_state = super::State::Absent;
    snapshot.acl_state = super::State::Present;
    snapshot
}

#[cfg(test)]
pub(crate) fn test_value<'a>(snapshot: &'a super::Snapshot, key: &[u8]) -> Option<&'a [u8]> {
    members(snapshot.data.as_deref()?)
        .find_map(|(kind, name, value)| (kind == XATTR && name == key).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_guide_matches_the_attribute_storage_limits() {
        let guide = include_str!("../../../docs/what-is-saved.md")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for text in [
            format!("Values up to {} KiB are stored inline", INLINE / 1024),
            "Larger ordinary values are stored in encrypted packs".into(),
            format!("{} MiB framing limit", MAX_ENCODED / (1024 * 1024)),
            format!(
                "ordinary values up to {} MiB each and ACLs up to {} KiB",
                INDIRECT_BYTES / (1024 * 1024),
                VALUE / 1024
            ),
            format!(
                "resource forks larger than {} KiB are streamed",
                INLINE / 1024
            ),
        ] {
            assert!(guide.contains(&text), "{text}");
        }
    }

    #[test]
    fn bounded_wire_rejects_noncanonical_and_overlong_records() -> Result<()> {
        let encoded = |system, name, value: Vec<u8>| {
            encode(system, std::iter::once((XATTR, name, value.as_slice()))).context("missing set")
        };
        let bytes = encoded(policy::LINUX, &b"user.\xff"[..], vec![7; VALUE])?;
        assert_eq!(check(&bytes)?, (policy::LINUX, None, false));
        assert!(check(bytes.get(..bytes.len() - 1).context("test record")?).is_err());
        let mut repeated = bytes.clone();
        repeated.extend(bytes.get(2..).context("test record")?);
        assert!(check(&repeated).is_err());
        assert!(
            check(&encoded(
                policy::LINUX,
                b"user.big",
                vec![0; INDIRECT_BYTES + 1]
            )?)
            .is_err()
        );
        assert_eq!(
            check(&encoded(policy::LINUX, b"user.overlay.test", vec![])?)?,
            (policy::LINUX, None, false)
        );
        assert_eq!(
            check(&encoded(policy::MACOS, b"com.apple.provenance", vec![])?)?,
            (policy::MACOS, None, false)
        );
        assert_eq!(
            check(&encoded(policy::FREEBSD, b"system.nfs4_acl", vec![])?)?,
            (policy::FREEBSD, None, false)
        );
        for (system, name) in [
            (policy::LINUX, &b"user."[..]),
            (policy::LINUX, b"trusted.test"),
            (policy::MACOS, b"\0"),
            (policy::FREEBSD, b"n\0me"),
        ] {
            assert!(check(&encoded(system, name, vec![])?).is_err());
        }
        assert!(check(&encoded(255, b"user.unknown", vec![])?).is_err());
        Ok(())
    }

    /// An attribute may have any name on FreeBSD, also that of Linux's ACL.
    #[test]
    fn only_the_type_makes_an_item_an_acl() -> Result<()> {
        let acl = [
            &2_u32.to_le_bytes()[..],
            &[1, 0, 6, 0, 255, 255, 255, 255],
            &[4, 0, 4, 0, 255, 255, 255, 255],
            &[32, 0, 0, 0, 255, 255, 255, 255],
        ]
        .concat();
        let items: [(u8, &[u8], &[u8]); 2] =
            [(XATTR, posix::ACCESS, b"note"), (POSIX_ACCESS, b"", &acl)];
        let data = encode(policy::FREEBSD, items.into_iter()).context("set")?;
        assert_eq!(check(&data)?, (policy::FREEBSD, Some(0o640), false));
        assert_eq!(members(&data).collect::<Vec<_>>(), items);
        let stored = catalog::captured(&data, |_, _| unreachable!())?;
        let items = catalog::read(&stored)?;
        assert_eq!(
            items
                .iter()
                .map(|item| (item.kind, item.name, item.value))
                .collect::<Vec<_>>(),
            [
                (1, &b"user.system.posix_acl_access"[..], Some(&b"note"[..])),
                (2, b"", Some(&acl)),
            ]
        );
        assert_eq!(
            catalog::native(&items, policy::FREEBSD, 0o640).0,
            Some(data)
        );
        for (system, kind, name, value) in [
            (policy::LINUX, POSIX_ACCESS, &b"x"[..], acl.as_slice()),
            (policy::MACOS, POSIX_ACCESS, b"", &acl),
            (policy::LINUX, NFS4_ACL, b"", &acl),
            (policy::LINUX, MACOS_ACL, b"", &[0; 8]),
            (policy::MACOS, NFS4_ACL, b"", &[0; 4]),
            (policy::FREEBSD, XATTR, b"", b"no name"),
            (policy::FREEBSD, PROTECTED, b"user.x", b""),
        ] {
            let data = encode(system, std::iter::once((kind, name, value))).context("set")?;
            assert!(check(&data).is_err(), "{system} {kind}");
        }
        Ok(())
    }
}
