//! Tell the Linux `NFSv4` ACL xattr (XDR) that only repeats the mode.

use super::acl_items::{self, Ace};

pub(super) const NAME: &[u8] = b"system.nfs4_acl";

const READ: u32 = 0x01;
/// Write and append.
const WRITE: u32 = 0x06;
const EXECUTE: u32 = 0x20;
/// The rights a mode speaks of.
const MODE: u32 = READ | WRITE | EXECUTE;
const DELETE_CHILD: u32 = 0x40;
/// Named attributes, attributes and the ACL read, synchronize: everybody has
/// them whatever the mode.
const EVERYBODY: u32 = 0x0012_0088;
/// Reading the attributes and the ACL: missing from an entry for everybody, it
/// is withheld, whatever the mode.
const VISIBLE: u32 = 0x0002_0080;
/// Write named attributes, attributes, the ACL or the owner: only the owner
/// can, whatever the mode.
const OWNER: u32 = 0x000c_0110;

/// Whether the ACL gives everybody exactly what the mode gives, and so says
/// nothing more.
pub(super) fn mode_only(bytes: &[u8], mode: u32, directory: bool) -> bool {
    let Some(entries) = acl_items::nfs4(bytes) else {
        return false;
    };
    // An owner can be a member of the group or not: nothing here says which.
    entries.iter().all(plain_entry)
        && [
            (true, false, mode >> 6),
            (true, true, mode >> 6),
            (false, true, mode >> 3),
            (false, false, mode),
        ]
        .into_iter()
        .all(|(owner, member, class)| {
            let (allowed, denied) = decided(&entries, owner, member);
            as_the_mode(allowed, denied, owner, class, directory)
        })
}

/// An entry of the three classes that is not inherited, audited or an alarm.
fn plain_entry(ace: &Ace<'_>) -> bool {
    ace.kind <= 1
        && ace.flags & !0x40 == 0
        && matches!(ace.who, b"OWNER@" | b"GROUP@" | b"EVERYONE@")
}

/// The rights allowed and denied to somebody: the first entry that speaks of
/// a right decides it.
fn decided(entries: &[Ace<'_>], owner: bool, member: bool) -> (u32, u32) {
    let (mut allowed, mut denied) = (0, 0);
    for ace in entries {
        if match ace.who {
            b"OWNER@" => owner,
            b"GROUP@" => member,
            _ => true,
        } {
            let new = ace.mask & !(allowed | denied);
            if ace.kind == 0 {
                allowed |= new;
            } else {
                denied |= new;
            }
        }
    }
    (allowed, denied)
}

fn as_the_mode(allowed: u32, denied: u32, owner: bool, class: u32, directory: bool) -> bool {
    let write = class & 0o2 != 0;
    let mut wanted = 0;
    for (bit, rights) in [(0o4, READ), (0o2, WRITE), (0o1, EXECUTE)] {
        if class & bit != 0 {
            wanted |= rights;
        }
    }
    // Who may write in a directory may delete in it. A file has no children,
    // and a server may leave the right undecided.
    let deletes = !directory || (if write { denied } else { allowed }) & DELETE_CHILD == 0;
    let usual = MODE | DELETE_CHILD;
    // The owner can change the ACL, and so has any other right already.
    allowed & MODE == wanted
        && allowed & VISIBLE == VISIBLE
        && deletes
        && (owner || allowed & !(usual | EVERYBODY) == 0)
        && denied & !(if owner { usual } else { usual | OWNER }) == 0
}

/// A mode-only list for servers that require setting an ACL to remove one.
#[cfg(target_os = "linux")]
pub(super) fn of_mode(mode: u32, directory: bool) -> Option<Vec<u8>> {
    let deletes = if directory { DELETE_CHILD } else { 0 };
    let all = MODE | deletes;
    let [owner, group, other] = [mode >> 6, mode >> 3, mode].map(|class| {
        [(4, READ), (2, WRITE | deletes), (1, EXECUTE)]
            .into_iter()
            .filter(|(bit, _)| class & bit != 0)
            .map(|(_, right)| right)
            .sum::<u32>()
    });
    let entries = [
        (0, 0, owner | EVERYBODY | OWNER, b"OWNER@".as_slice()),
        (1, 0, all & !owner, b"OWNER@"),
        (0, 0x40, group | EVERYBODY, b"GROUP@"),
        (1, 0x40, all & !group, b"GROUP@"),
        (0, 0, other | EVERYBODY, b"EVERYONE@"),
    ];
    let mut stored = u32::try_from(entries.len()).ok()?.to_be_bytes().to_vec();
    for (kind, flags, mask, who) in entries {
        acl_items::push_ace(
            &mut stored,
            &Ace {
                kind,
                flags,
                mask,
                who,
            },
        )?;
    }
    Some(stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHO: [&[u8]; 3] = [b"OWNER@", b"GROUP@", b"EVERYONE@"];

    fn acl(aces: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
        let mut data = u32::try_from(aces.len())
            .unwrap_or_default()
            .to_be_bytes()
            .to_vec();
        for (kind, flags, mask, who) in aces {
            let len = u32::try_from(who.len()).unwrap_or_default();
            for word in [*kind, *flags, *mask, len] {
                data.extend(word.to_be_bytes());
            }
            data.extend(*who);
            data.resize(data.len().next_multiple_of(4), 0);
        }
        data
    }

    fn rights(class: u32) -> u32 {
        [(4, READ), (2, WRITE | DELETE_CHILD), (1, EXECUTE)]
            .into_iter()
            .filter(|(bit, _)| class & bit != 0)
            .map(|(_, rights)| rights)
            .sum()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_replacement_list_says_only_what_the_mode_says() -> anyhow::Result<()> {
        use anyhow::Context as _;

        for mode in 0..=0o777 {
            for directory in [false, true] {
                let value = of_mode(mode, directory).context("mode-only ACL")?;
                assert!(mode_only(&value, mode, directory));
                for bit in 0..9 {
                    assert!(!mode_only(&value, mode ^ (1 << bit), directory));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn the_acl_a_server_makes_from_a_mode_says_no_more_than_the_mode() {
        for mode in 0..0o1000 {
            for directory in [false, true] {
                let deletes = if directory { u32::MAX } else { !DELETE_CHILD };
                let [owner, group, other] =
                    [mode >> 6, mode >> 3, mode].map(|class| rights(class & 7) & deletes);
                let every = (MODE | DELETE_CHILD) & deletes;
                let made = acl(&[
                    (0, 0, owner | EVERYBODY | OWNER, b"OWNER@"),
                    (1, 0, every & !owner, b"OWNER@"),
                    (0, 0x40, group | EVERYBODY, b"GROUP@"),
                    (1, 0x40, every & !group | OWNER, b"GROUP@"),
                    (0, 0, other | EVERYBODY, b"EVERYONE@"),
                ]);
                assert!(mode_only(&made, mode, directory), "{mode:o} {directory}");
                for bit in 0..9 {
                    assert!(!mode_only(&made, mode ^ (1 << bit), directory));
                }
            }
        }
    }

    /// Whether somebody has one right, asked entry by entry.
    fn has(aces: &[(u32, u32, u32, &[u8])], right: u32, owner: bool, member: bool) -> bool {
        aces.iter()
            .find(|(_, _, mask, who)| {
                mask & right != 0
                    && (*who == b"EVERYONE@"
                        || owner && *who == b"OWNER@"
                        || member && *who == b"GROUP@")
            })
            .is_some_and(|(kind, ..)| *kind == 0)
    }

    #[test]
    fn an_acl_taken_for_the_mode_gives_everybody_the_same_as_the_mode() {
        let masks = [READ, 0x02, 0x04, WRITE, WRITE | DELETE_CHILD, MODE, 0x40];
        let mut single = Vec::new();
        for kind in [0, 1] {
            for who in WHO {
                for mask in masks {
                    single.push((kind, 0, mask, who));
                }
            }
        }
        let mut accepted = 0;
        for a in &single {
            for b in &single {
                for c in &single {
                    let aces = [*a, *b, *c, (0, 0, VISIBLE, WHO[2])];
                    let bytes = acl(&aces);
                    let class = |owner, member| {
                        [(4, READ), (2, 0x02), (1, EXECUTE)]
                            .into_iter()
                            .filter(|(_, right)| has(&aces, *right, owner, member))
                            .map(|(bit, _)| bit)
                            .sum::<u32>()
                    };
                    let mode =
                        class(true, false) << 6 | class(false, true) << 3 | class(false, false);
                    if !mode_only(&bytes, mode, true) {
                        continue;
                    }
                    accepted += 1;
                    for (owner, member, bits) in [
                        (true, false, mode >> 6),
                        (true, true, mode >> 6),
                        (false, true, mode >> 3),
                        (false, false, mode),
                    ] {
                        for (right, bit) in [(READ, 4), (0x02, 2), (0x04, 2), (EXECUTE, 1)] {
                            assert_eq!(
                                has(&aces, right, owner, member),
                                bits & bit != 0,
                                "{aces:x?} as {mode:o}: right {right:x}"
                            );
                        }
                        // The first entry that speaks of deleting.
                        let deletes = aces.iter().find(|(_, _, mask, who)| {
                            mask & DELETE_CHILD != 0
                                && (*who == WHO[2]
                                    || owner && *who == WHO[0]
                                    || member && *who == WHO[1])
                        });
                        assert!(
                            deletes.is_none_or(|(kind, ..)| (*kind == 0) == (bits & 2 != 0)),
                            "{aces:x?} as {mode:o}: deletes"
                        );
                    }
                }
            }
        }
        assert!(accepted > 100, "{accepted}");
    }

    #[test]
    fn whatever_a_mode_has_no_word_for_is_more_than_the_mode() {
        let all = 0x001f_01ff;
        let good = [
            (0, 0, all, WHO[0]),
            (0, 0x40, 0x0012_0089, WHO[1]),
            (0, 0, 0x0012_0088, WHO[2]),
        ];
        assert!(mode_only(&acl(&good), 0o740, true));
        // A file has no children.
        let mut file = vec![(0, 0x40, DELETE_CHILD, WHO[1])];
        file.extend(good);
        assert!(mode_only(&acl(&file), 0o740, false));
        assert!(!mode_only(&acl(&file), 0o740, true));
        // Nobody else may read the attributes, by saying nothing of it.
        assert!(!mode_only(&acl(&good[..2]), 0o740, true));
        for more in [
            // Deleting without writing, or writing without deleting.
            (1, 0x40, 1 << 16, WHO[1]),
            (1, 0, DELETE_CHILD, WHO[0]),
            (0, 0x40, DELETE_CHILD, WHO[1]),
            (0, 0x40, 0x02, WHO[1]),
            (0, 0, 0x0004_0000, WHO[1]),
            (1, 0, 0x80, WHO[0]),
            (1, 0, 0x04, WHO[0]),
            (1, 0, 0x0002_0000, WHO[2]),
            // Inherited, audited, an alarm, somebody by number.
            (0, 1, READ, WHO[0]),
            (0, 0x10, READ, WHO[0]),
            (2, 0, READ, WHO[0]),
            (3, 0, READ, WHO[0]),
            (0, 0, READ, b"1001"),
            (1, 0x40, READ, b"1002"),
            // What no ACL can hold.
            (0, 0, READ, b"alice@example.org"),
            (0, 0, 1 << 31, WHO[0]),
        ] {
            let mut aces = vec![more];
            aces.extend(good);
            assert!(!mode_only(&acl(&aces), 0o740, true), "{more:x?}");
        }
        let bytes = acl(&good);
        for end in 0..bytes.len() {
            assert!(
                bytes
                    .get(..end)
                    .is_some_and(|bytes| !mode_only(bytes, 0o740, true))
            );
        }
        assert!(!mode_only(
            &[bytes.clone(), vec![0; 4]].concat(),
            0o740,
            true
        ));
        let mut bad_padding = acl(&[(0, 0, all, WHO[0])]);
        if let Some(last) = bad_padding.last_mut() {
            *last = 1;
        }
        assert!(!mode_only(&bad_padding, 0o700, true));
    }
}
