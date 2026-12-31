//! Recognize the mode-only subset of Linux's `NFSv4` ACL xattr (XDR).

use super::acl_items;

pub(super) const NAME: &[u8] = b"system.nfs4_acl";

/// Write and append.
const WRITE: u32 = 0x06;
/// Read, write, append and execute: the rights a mode speaks of.
const MODE: u32 = 0x27;
const DELETE_CHILD: u32 = 0x40;
/// Named attributes, attributes and the ACL read, synchronize: everybody has
/// them whatever the mode.
const EVERYBODY: u32 = 0x0012_0088;
/// Write named attributes, attributes, the ACL or the owner: only the owner
/// can, whatever the mode.
const OWNER: u32 = 0x000c_0110;

/// Whether the ACL says nothing that the mode does not say.
pub(super) fn mode_only(bytes: &[u8]) -> bool {
    acl_items::nfs4(bytes).is_some_and(|entries| {
        // The write bit of a mode is the right to write and to append, and in
        // a directory to delete too. They have to go together in every entry:
        // the first that speaks of a right decides it. The owner may have the
        // right to delete on its own.
        let deletes = entries
            .iter()
            .any(|ace| ace.who != b"OWNER@" && ace.mask & DELETE_CHILD != 0);
        entries.iter().all(|ace| {
            let write = if deletes && ace.who != b"OWNER@" {
                WRITE | DELETE_CHILD
            } else {
                WRITE
            };
            says_a_mode(ace) && [0, write].contains(&(ace.mask & write))
        })
    })
}

fn says_a_mode(ace: &acl_items::Ace<'_>) -> bool {
    if ace.flags & !0x40 != 0 {
        return false;
    }
    let mode = MODE | DELETE_CHILD;
    let usual = match (ace.kind, ace.who) {
        (0, b"OWNER@") => u32::MAX,
        (0, b"GROUP@" | b"EVERYONE@") => mode | EVERYBODY,
        (1, b"OWNER@") => mode,
        (1, b"GROUP@" | b"EVERYONE@") => mode | OWNER,
        _ => return false,
    };
    ace.mask & !usual == 0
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
            ace(1, 0x40, 6, b"GROUP@"),
            ace(0, 0, 1, b"EVERYONE@"),
        ]);
        assert!(mode_only(&good));
        assert!(mode_only(&acl(&[
            ace(1, 0x40, 0x46, b"GROUP@"),
            ace(1, 0, 0x000c_0110, b"EVERYONE@"),
            ace(0, 0, 0x0012_00a9, b"EVERYONE@"),
        ])));
        for end in 0..good.len() {
            assert!(good.get(..end).is_some_and(|bytes| !mode_only(bytes)));
        }
        for flags in [1, 2, 4, 8, 0x10, 0x20, 0x80, 0x100] {
            assert!(!mode_only(&acl(&[ace(0, flags, 1, b"OWNER@")])));
        }
        for bad in [
            // Deleting is denied apart from writing, or allowed without it.
            acl(&[ace(1, 0x40, 0x0001_0000, b"GROUP@")]),
            acl(&[ace(1, 0x40, 0x40, b"GROUP@")]),
            acl(&[ace(0, 0, 0x40, b"EVERYONE@")]),
            acl(&[ace(0, 0, 0x27, b"GROUP@"), ace(1, 0, 0x46, b"GROUP@")]),
            acl(&[ace(1, 0, 0x06, b"GROUP@"), ace(0, 0, 0x46, b"GROUP@")]),
            // Writing without appending.
            acl(&[ace(1, 0, 0x04, b"OWNER@"), ace(0, 0, 0x1f_01ff, b"OWNER@")]),
            acl(&[ace(0, 0, 0x27, b"OWNER@"), ace(0, 0, 0x23, b"GROUP@")]),
            acl(&[ace(1, 0, 0x80, b"OWNER@")]),
            acl(&[ace(0, 0, 0x0004_0000, b"GROUP@")]),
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
