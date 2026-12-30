//! Version 1: format, system, then sorted (u8 name length, little-endian
//! u32 value length, name, value) records. Empty sets have no encoding.

use super::{policy, posix};
use anyhow::{Context, Result, ensure};

pub(crate) mod catalog;

pub(crate) const INLINE: usize = 64 * 1024;
pub(crate) const VALUE: usize = 64 * 1024;
pub(crate) const MAX_ENCODED: usize = 8 * 1024 * 1024;
// Native descriptor APIs transfer a whole attribute at a time. Limit the
// payload buffers independently of the catalog's encoded size.
pub(crate) const INDIRECT_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_NATIVE: usize = MAX_ENCODED + INDIRECT_BYTES;
pub(super) const NAME_LIST: usize = MAX_ENCODED;
pub(super) const ITEM_HEADER: usize = 13;

pub(super) fn item_length(system: u8, name: &[u8], value_len: usize) -> usize {
    ITEM_HEADER
        + name.len()
        + usize::from(system == policy::FREEBSD) * b"user.".len()
        + if value_len <= INLINE { value_len } else { 0 }
}

struct Record<'a> {
    name: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

/// Borrow the members of a set after `check` has validated the whole encoding.
pub(super) fn members(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = data.get(2..).unwrap_or_default();
    std::iter::from_fn(move || {
        let next = record(rest).ok()?;
        rest = next.rest;
        Some((next.name, next.value))
    })
}

fn record(data: &[u8]) -> Result<Record<'_>> {
    let (&len, tail) = data
        .split_first()
        .context("Missing attribute name length")?;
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
    Ok(Record { name, value, rest })
}

pub(super) fn encode<'a>(
    system: u8,
    names: impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone,
) -> Option<Vec<u8>> {
    let bytes = names
        .clone()
        .map(|(name, value)| 5 + name.len() + value.len())
        .sum::<usize>();
    if bytes == 0 {
        return None;
    }
    let mut data = Vec::with_capacity(bytes + 2);
    data.extend([1, system]);
    for (name, value) in names {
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
    let mut previous: &[u8] = &[];
    while !rest.is_empty() {
        let Record {
            name,
            value,
            rest: next,
        } = record(rest)?;
        ensure!(previous < name, "Attribute names are not strictly sorted");
        previous = name;
        rest = next;
        ensure!(!name.contains(&0), "NUL in attribute name");
        match (*system, name) {
            (policy::LINUX, posix::ACCESS) => {
                access = Some(posix::mode(value).context("Invalid access ACL")?);
            }
            (policy::LINUX, posix::DEFAULT) => {
                ensure!(posix::mode(value).is_some(), "Invalid default ACL");
                default = true;
            }
            (policy::MACOS | policy::FREEBSD, _)
            | (policy::LINUX, [b'u', b's', b'e', b'r', b'.', _, ..]) => (),
            _ => anyhow::bail!("Forbidden name in attribute set"),
        }
    }
    Ok((*system, access, default))
}

#[cfg(test)]
pub(crate) fn test_snapshot(name: &[u8], value: &[u8]) -> super::Snapshot {
    super::Snapshot {
        data: encode(super::SYSTEM, std::iter::once((name, value))).map(std::sync::Arc::new),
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

#[cfg(test)]
pub(crate) fn test_value<'a>(snapshot: &'a super::Snapshot, key: &[u8]) -> Option<&'a [u8]> {
    members(snapshot.data.as_deref()?).find_map(|(name, value)| (name == key).then_some(value))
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
                "ordinary values up to {} MiB each and Linux ACLs up to {} KiB",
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
            encode(system, std::iter::once((name, value.as_slice()))).context("missing set")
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
}
