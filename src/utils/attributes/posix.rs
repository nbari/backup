//! Linux's little-endian POSIX ACL xattr. The mode of a default ACL is
//! independent of the directory's access mode.

pub(super) const ACCESS: &[u8] = b"system.posix_acl_access";
pub(super) const DEFAULT: &[u8] = b"system.posix_acl_default";

/// Linux may return the named IDs out of order. Sort only within each named
/// run, leaving validation of tags, duplicates and all other fields to `mode`.
pub(super) fn sort_named(bytes: &mut [u8]) {
    if let Some((_, rest)) = bytes.split_first_chunk_mut::<4>() {
        let (entries, _) = rest.as_chunks_mut::<8>();
        let tag = |[lo, hi, ..]: &[u8; 8]| u16::from_le_bytes([*lo, *hi]);
        for run in entries.chunk_by_mut(|a, b| tag(a) == tag(b)) {
            if run.first().is_some_and(|entry| matches!(tag(entry), 2 | 8)) {
                run.sort_unstable_by_key(|[_, _, _, _, a, b, c, d]| {
                    u32::from_le_bytes([*a, *b, *c, *d])
                });
            }
        }
    }
}

/// The low nine mode bits represented by a well-formed ACL.
pub(super) fn mode(bytes: &[u8]) -> Option<u32> {
    let (version, rest) = bytes.split_first_chunk::<4>()?;
    if u32::from_le_bytes(*version) != 2 {
        return None;
    }
    let (entries, tail) = rest.as_chunks::<8>();
    if !tail.is_empty() {
        return None;
    }
    let (mut owner, mut group, mut other) = (None, None, None);
    let mut mask = None;
    let (mut last_tag, mut last_id) = (0, 0);
    let mut named = false;
    for &[tag_lo, tag_hi, perm_lo, perm_hi, i0, i1, i2, i3] in entries {
        let tag = u16::from_le_bytes([tag_lo, tag_hi]);
        let perm = u32::from(u16::from_le_bytes([perm_lo, perm_hi]));
        let id = u32::from_le_bytes([i0, i1, i2, i3]);
        let has_id = matches!(tag, 2 | 8);
        if perm > 7
            || has_id == (id == u32::MAX)
            || tag < last_tag
            || (tag == last_tag && (!has_id || id <= last_id))
        {
            return None;
        }
        match tag {
            1 => owner = Some(perm),
            2 | 8 => named = true,
            4 => group = Some(perm),
            16 => mask = Some(perm),
            32 => other = Some(perm),
            _ => return None,
        }
        (last_tag, last_id) = (tag, id);
    }
    if named && mask.is_none() {
        return None;
    }
    Some((owner? << 6) | (mask.unwrap_or(group?) << 3) | other?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut raw = 2_u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            raw.extend(tag.to_le_bytes());
            raw.extend(perm.to_le_bytes());
            raw.extend(id.to_le_bytes());
        }
        raw
    }

    #[test]
    fn rejects_malformed_posix_acls_and_uses_the_mask_for_mode() {
        const OWNER: (u16, u16, u32) = (1, 6, u32::MAX);
        const USER: (u16, u16, u32) = (2, 7, 123);
        const GROUP: (u16, u16, u32) = (4, 1, u32::MAX);
        const MASK: (u16, u16, u32) = (16, 4, u32::MAX);
        const OTHER: (u16, u16, u32) = (32, 0, u32::MAX);
        assert_eq!(
            mode(&encode(&[OWNER, USER, GROUP, MASK, OTHER])),
            Some(0o640)
        );
        assert_eq!(mode(&encode(&[OWNER, GROUP, OTHER])), Some(0o610));
        for invalid in [
            encode(&[OWNER, USER, GROUP, OTHER]),             // missing mask
            encode(&[OWNER, GROUP, USER, MASK, OTHER]),       // wrong order
            encode(&[OWNER, USER, USER, GROUP, MASK, OTHER]), // repeated ID
            encode(&[OWNER, (2, 7, u32::MAX), GROUP, MASK, OTHER]),
            encode(&[OWNER, USER, (4, 1, 0), MASK, OTHER]),
            encode(&[OWNER, USER, GROUP, MASK, (32, 8, u32::MAX)]),
            encode(&[OWNER, USER, GROUP, MASK, (64, 0, u32::MAX)]),
            encode(&[OWNER, USER, MASK, OTHER]),
            [encode(&[OWNER, GROUP, OTHER]), vec![0]].concat(),
            [3_u32.to_le_bytes().to_vec(), encode(&[OWNER, GROUP, OTHER])].concat(),
        ] {
            assert_eq!(mode(&invalid), None, "{invalid:?}");
        }
    }
}
