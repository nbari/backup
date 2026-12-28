//! Version 1: format, system, then sorted (u8 name length, little-endian
//! u32 value length, name, value) records. Empty sets have no encoding.

use super::{policy, posix};
use anyhow::{Context, Result, ensure};

pub(crate) const VALUE: usize = 64 * 1024;
pub(crate) const PLAIN: usize = 256 * 1024;
pub(crate) const NAMES: usize = 256;
pub(crate) const MAX_ENCODED: usize = 2 + PLAIN + NAMES * 5 + 2 * (5 + 255 + VALUE);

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
    ensure!(size <= VALUE, "Attribute value exceeds its limit");
    let (name, tail) = tail
        .split_at_checked(usize::from(len))
        .context("Short attribute name")?;
    let (value, rest) = tail
        .split_at_checked(size)
        .context("Short attribute value")?;
    Ok(Record { name, value, rest })
}

pub(crate) fn without_access(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let (system, access, _) = check(data)?;
    ensure!(
        access.is_some(),
        "Attribute set has no access ACL to remove"
    );
    let mut rest = data.get(2..).context("Missing attribute set header")?;
    while !rest.is_empty() {
        let Record {
            name, rest: next, ..
        } = record(rest)?;
        if name == posix::ACCESS {
            let prefix = data
                .get(2..data.len() - rest.len())
                .context("Invalid access ACL offset")?;
            if prefix.is_empty() && next.is_empty() {
                return Ok(None);
            }
            let mut new = Vec::with_capacity(2 + prefix.len() + next.len());
            new.extend([1, system]);
            new.extend(prefix);
            new.extend(next);
            return Ok(Some(new));
        }
        rest = next;
    }
    anyhow::bail!("Attribute set has no access ACL to remove")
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
        !rest.is_empty() && data.len() <= MAX_ENCODED,
        "Invalid attribute set length"
    );
    let (mut count, mut bytes) = (0, 0);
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
            | (policy::LINUX, [b'u', b's', b'e', b'r', b'.', _, ..]) => {
                count += 1;
                bytes += name.len() + value.len();
                ensure!(
                    count <= NAMES && bytes <= PLAIN,
                    "Plain attribute set exceeds its limit"
                );
            }
            _ => anyhow::bail!("Forbidden name in attribute set"),
        }
    }
    Ok((*system, access, default))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(check(&encoded(policy::LINUX, b"user.big", vec![0; VALUE + 1])?).is_err());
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
