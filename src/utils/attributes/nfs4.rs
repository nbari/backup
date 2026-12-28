//! Recognize the mode-only subset of Linux's `NFSv4` ACL xattr (XDR).

pub(super) const NAME: &[u8] = b"system.nfs4_acl";

pub(super) fn mode_only(bytes: &[u8]) -> bool {
    decode_mode_only(bytes).is_some()
}

fn decode_mode_only(mut bytes: &[u8]) -> Option<()> {
    fn word(bytes: &mut &[u8]) -> Option<u32> {
        let (value, rest) = bytes.split_first_chunk::<4>()?;
        *bytes = rest;
        Some(u32::from_be_bytes(*value))
    }
    let count = word(&mut bytes)?;
    for _ in 0..count {
        let kind = word(&mut bytes)?;
        let flags = word(&mut bytes)?;
        let mask = word(&mut bytes)?;
        let size = usize::try_from(word(&mut bytes)?).ok()?;
        if kind > 1 || flags & !0x40 != 0 || mask & !0x001f_07ff != 0 {
            return None;
        }
        let (who, rest) = bytes.split_at_checked(size)?;
        let (padding, rest) = rest.split_at_checked(size.wrapping_neg() & 3)?;
        if !matches!(who, b"OWNER@" | b"GROUP@" | b"EVERYONE@")
            || padding.iter().any(|&byte| byte != 0)
        {
            return None;
        }
        bytes = rest;
    }
    bytes.is_empty().then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_mode_only_xdr_acls_are_accepted() {
        let ace = |kind: u32, flags: u32, mask: u32, who: &[u8]| {
            let mut data = Vec::new();
            for word in [
                kind,
                flags,
                mask,
                u32::try_from(who.len()).unwrap_or_default(),
            ] {
                data.extend(word.to_be_bytes());
            }
            data.extend(who);
            data.resize(data.len().next_multiple_of(4), 0);
            data
        };
        let acl = |aces: &[Vec<u8>]| {
            let mut data = u32::try_from(aces.len())
                .unwrap_or_default()
                .to_be_bytes()
                .to_vec();
            for ace in aces {
                data.extend(ace);
            }
            data
        };
        let good = acl(&[
            ace(0, 0, 0x1f_01ff, b"OWNER@"),
            ace(1, 0x40, 2, b"GROUP@"),
            ace(0, 0, 1, b"EVERYONE@"),
        ]);
        assert!(mode_only(&good));
        for end in 0..good.len() {
            assert!(good.get(..end).is_some_and(|bytes| !mode_only(bytes)));
        }
        for flags in [1, 2, 4, 8, 0x10, 0x20, 0x80, 0x100] {
            assert!(!mode_only(&acl(&[ace(0, flags, 1, b"OWNER@")])));
        }
        for bad in [
            acl(&[ace(2, 0, 1, b"OWNER@")]),
            acl(&[ace(3, 0, 1, b"OWNER@")]),
            acl(&[ace(0, 0, 1, b"alice@example.org")]),
            acl(&[ace(0, 0, 1 << 31, b"OWNER@")]),
            [good.clone(), vec![0; 4]].concat(),
        ] {
            assert!(!mode_only(&bad));
        }
        let mut bad_padding = acl(&[ace(0, 0, 1, b"OWNER@")]);
        if let Some(last) = bad_padding.last_mut() {
            *last = 1;
        }
        assert!(!mode_only(&bad_padding));
    }
}
