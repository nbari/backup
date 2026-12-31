//! ACLs as the catalog stores them, and as FreeBSD and macOS hand them over.
//!
//! Everything here works on bytes and numbers, so every system can test all
//! of it. The system calls are in `platform::acl`.

/// `ACE4_IDENTIFIER_GROUP`: a numeric `who` is a group.
const GROUP: u32 = 0x40;
const OWNER_AT: &[u8] = b"OWNER@";
const GROUP_AT: &[u8] = b"GROUP@";
const EVERYONE_AT: &[u8] = b"EVERYONE@";
/// Every access bit of RFC 8881 that the format lists.
const NFS4_MASK: u32 = 0x001f_07ff;

/// One entry of a stored `NFSv4` ACL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ace<'a> {
    pub kind: u32,
    pub flags: u32,
    pub mask: u32,
    pub who: &'a [u8],
}

fn word(bytes: &mut &[u8]) -> Option<u32> {
    let (value, rest) = bytes.split_first_chunk::<4>()?;
    *bytes = rest;
    Some(u32::from_be_bytes(*value))
}

/// The entries of a stored `NFSv4` ACL, or nothing if the format does not
/// allow the bytes.
pub(super) fn nfs4(mut bytes: &[u8]) -> Option<Vec<Ace<'_>>> {
    let count = usize::try_from(word(&mut bytes)?).ok()?;
    // Four numbers and at least one padded byte of a name.
    if count > bytes.len() / 20 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = word(&mut bytes)?;
        let flags = word(&mut bytes)?;
        let mask = word(&mut bytes)?;
        let size = usize::try_from(word(&mut bytes)?).ok()?;
        let (who, rest) = bytes.split_at_checked(size)?;
        let (padding, rest) = rest.split_at_checked(size.wrapping_neg() & 3)?;
        if kind > 3
            || flags > 0xff
            || mask & !NFS4_MASK != 0
            || padding.iter().any(|&byte| byte != 0)
            || !(matches!(who, OWNER_AT | GROUP_AT | EVERYONE_AT) || number(who).is_some())
        {
            return None;
        }
        entries.push(Ace {
            kind,
            flags,
            mask,
            who,
        });
        bytes = rest;
    }
    bytes.is_empty().then_some(entries)
}

/// A user or group number in its only spelling.
fn number(who: &[u8]) -> Option<u32> {
    if who.first() == Some(&b'0') && who.len() > 1 || !who.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let id = std::str::from_utf8(who).ok()?.parse().ok()?;
    (id != u32::MAX).then_some(id)
}

pub(super) fn push_ace(out: &mut Vec<u8>, ace: &Ace<'_>) -> Option<()> {
    let len = u32::try_from(ace.who.len()).ok()?;
    for value in [ace.kind, ace.flags, ace.mask, len] {
        out.extend(value.to_be_bytes());
    }
    out.extend(ace.who);
    out.resize(out.len().next_multiple_of(4), 0);
    Some(())
}

/// `struct acl_entry` of FreeBSD's `sys/acl.h`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct FreebsdEntry {
    pub tag: u32,
    pub id: u32,
    pub perm: u32,
    pub entry_type: u16,
    pub flags: u16,
}

/// `ACL_MAX_ENTRIES` of FreeBSD.
pub(super) const FREEBSD_ENTRIES: usize = 254;
const NO_ID: u32 = u32::MAX;

mod tag {
    pub const USER_OBJ: u32 = 0x01;
    pub const USER: u32 = 0x02;
    pub const GROUP_OBJ: u32 = 0x04;
    pub const GROUP: u32 = 0x08;
    pub const OTHER: u32 = 0x20;
    pub const EVERYONE: u32 = 0x40;
}

/// FreeBSD's access bits beside the stored ones.
const FREEBSD_MASK: [(u32, u32); 14] = [
    (0x0001, 0x20),        // execute
    (0x0008, 0x01),        // read data
    (0x0010, 0x02),        // write data
    (0x0020, 0x04),        // append data
    (0x0040, 0x08),        // read named attributes
    (0x0080, 0x10),        // write named attributes
    (0x0100, 0x40),        // delete child
    (0x0200, 0x80),        // read attributes
    (0x0400, 0x100),       // write attributes
    (0x0800, 0x0001_0000), // delete
    (0x1000, 0x0002_0000), // read ACL
    (0x2000, 0x0004_0000), // write ACL
    (0x4000, 0x0008_0000), // write owner
    (0x8000, 0x0010_0000), // synchronize
];
/// The inheritance and audit flags have the same bits on both sides.
const FREEBSD_FLAGS: u32 = 0xbf;

/// Translate a set of bits, or nothing when a bit has no counterpart.
fn bits(value: u32, table: impl Iterator<Item = (u32, u32)>) -> Option<u32> {
    let (mut left, mut out) = (value, 0);
    for (from, to) in table {
        if value & from != 0 {
            left &= !from;
            out |= to;
        }
    }
    (left == 0).then_some(out)
}

/// The stored form of a native `NFSv4` ACL.
pub(super) fn nfs4_from_freebsd(entries: &[FreebsdEntry]) -> Option<Vec<u8>> {
    let mut out = u32::try_from(entries.len()).ok()?.to_be_bytes().to_vec();
    for entry in entries {
        let kind = match entry.entry_type {
            0x100 => 0,
            0x200 => 1,
            0x400 => 2,
            0x800 => 3,
            _ => return None,
        };
        let flags = u32::from(entry.flags);
        if flags & !FREEBSD_FLAGS != 0 {
            return None;
        }
        let name;
        let (who, group) = match entry.tag {
            tag::USER_OBJ => (OWNER_AT, 0),
            tag::GROUP_OBJ => (GROUP_AT, 0),
            tag::EVERYONE => (EVERYONE_AT, 0),
            tag::USER | tag::GROUP if entry.id != NO_ID => {
                name = entry.id.to_string();
                (
                    name.as_bytes(),
                    if entry.tag == tag::GROUP { GROUP } else { 0 },
                )
            }
            _ => return None,
        };
        push_ace(
            &mut out,
            &Ace {
                kind,
                flags: flags | group,
                mask: bits(entry.perm, FREEBSD_MASK.into_iter())?,
                who,
            },
        )?;
    }
    Some(out)
}

/// The native entries of a stored `NFSv4` ACL. An ACL with a right this
/// system does not know is refused whole: without it, a denial could be lost.
pub(super) fn nfs4_to_freebsd(bytes: &[u8]) -> Option<Vec<FreebsdEntry>> {
    let entries = nfs4(bytes)?;
    if entries.len() > FREEBSD_ENTRIES {
        return None;
    }
    entries
        .into_iter()
        .map(|ace| {
            let group = ace.flags & GROUP != 0;
            let (tag, id) = match ace.who {
                OWNER_AT => (tag::USER_OBJ, NO_ID),
                GROUP_AT => (tag::GROUP_OBJ, NO_ID),
                EVERYONE_AT => (tag::EVERYONE, NO_ID),
                who if group => (tag::GROUP, number(who)?),
                who => (tag::USER, number(who)?),
            };
            let back = FREEBSD_MASK
                .into_iter()
                .map(|(native, stored)| (stored, native));
            Some(FreebsdEntry {
                tag,
                id,
                perm: bits(ace.mask, back)?,
                entry_type: 0x100 << ace.kind,
                flags: u16::try_from(ace.flags & !GROUP).ok()?,
            })
        })
        .collect()
}

/// The stored form of a native POSIX.1e ACL: Linux's, sorted. Its tags and
/// rights are the same numbers on both systems.
pub(super) fn posix_from_freebsd(entries: &[FreebsdEntry]) -> Option<Vec<u8>> {
    let mut entries = entries.to_vec();
    for entry in &mut entries {
        if entry.perm > 7 || entry.entry_type != 0 || entry.flags != 0 {
            return None;
        }
        if !matches!(entry.tag, tag::USER | tag::GROUP) {
            entry.id = NO_ID;
        }
    }
    entries.sort_unstable_by_key(|entry| (entry.tag, entry.id));
    let mut out = 2_u32.to_le_bytes().to_vec();
    for entry in &entries {
        out.extend(u16::try_from(entry.tag).ok()?.to_le_bytes());
        out.extend(u16::try_from(entry.perm).ok()?.to_le_bytes());
        out.extend(entry.id.to_le_bytes());
    }
    super::posix::mode(&out).is_some().then_some(out)
}

/// The native entries of a POSIX.1e ACL that says what this mode says.
pub(super) fn posix_of_mode(mode: u32) -> [FreebsdEntry; 3] {
    [
        (tag::USER_OBJ, mode >> 6),
        (tag::GROUP_OBJ, mode >> 3),
        (tag::OTHER, mode),
    ]
    .map(|(tag, perm)| FreebsdEntry {
        tag,
        id: NO_ID,
        perm: perm & 7,
        ..FreebsdEntry::default()
    })
}

/// The native entries of a stored POSIX.1e ACL.
pub(super) fn posix_to_freebsd(bytes: &[u8]) -> Option<Vec<FreebsdEntry>> {
    super::posix::mode(bytes)?;
    let (entries, _) = bytes.get(4..)?.as_chunks::<8>();
    (entries.len() <= FREEBSD_ENTRIES).then(|| {
        entries
            .iter()
            .map(|&[t0, t1, p0, p1, i0, i1, i2, i3]| FreebsdEntry {
                tag: u32::from(u16::from_le_bytes([t0, t1])),
                id: u32::from_le_bytes([i0, i1, i2, i3]),
                perm: u32::from(u16::from_le_bytes([p0, p1])),
                ..FreebsdEntry::default()
            })
            .collect()
    })
}

/// `KAUTH_FILESEC_MAGIC`, which opens the external form of a macOS ACL.
const FILESEC: u32 = 0x012c_c16d;
/// The magic number and the owner and group GUIDs before the ACL.
const FILESEC_HEAD: usize = 36;
const MACOS_ACE: usize = 24;
/// `KAUTH_ACL_MAX_ENTRIES`.
const MACOS_ENTRIES: usize = 128;

/// Whether the format allows these bytes as a macOS ACL: flags, count, and
/// entries whose kind is one of the four.
pub(super) fn macos(bytes: &[u8]) -> bool {
    macos_entries(bytes).is_some()
}

fn macos_entries(mut bytes: &[u8]) -> Option<(u32, &[[u8; MACOS_ACE]])> {
    let flags = word(&mut bytes)?;
    let count = usize::try_from(word(&mut bytes)?).ok()?;
    let (entries, rest) = bytes.as_chunks::<MACOS_ACE>();
    let kinds = entries.iter().all(|entry| {
        // The entry's flags follow the 16-byte GUID; their low byte is last.
        entry
            .get(19)
            .is_some_and(|low| (1..=4).contains(&(low & 0xf)))
    });
    (rest.is_empty() && entries.len() == count && kinds).then_some((flags, entries))
}

// sys/kauth.h. Generic write includes delete, delete_child, add_file
// (write_data), and add_subdirectory (append_data).
const MACOS_GENERIC_DELETE: u32 = (1 << 21) | (1 << 23);
pub(super) const MACOS_DELETE: u32 = 1 << 4;
pub(super) const MACOS_CHANGE_CHILDREN: u32 = (1 << 2) | (1 << 5) | (1 << 6);

fn macos_flags(entry: &[u8; MACOS_ACE]) -> u32 {
    let mut tail = entry.get(16..).unwrap_or_default();
    word(&mut tail).unwrap_or_default()
}

pub(super) fn macos_deny_only(bytes: &[u8]) -> bool {
    macos_entries(bytes)
        .is_some_and(|(_, entries)| entries.iter().all(|entry| macos_flags(entry) & 0xf == 2))
}

pub(super) fn macos_denies(bytes: &[u8], rights: u32) -> bool {
    macos_entries(bytes).is_some_and(|(_, entries)| {
        entries.iter().any(|entry| {
            let flags = macos_flags(entry);
            let mask = entry
                .last_chunk::<4>()
                .copied()
                .map_or(0, u32::from_be_bytes);
            flags & 0x10f == 2 && mask & (rights | MACOS_GENERIC_DELETE) != 0
        })
    })
}

/// The stored form of what `acl_copy_ext` writes: a `kauth_filesec` in
/// network byte order. The owner and group GUIDs in it are not part of the ACL.
pub(super) fn macos_from_external(bytes: &[u8]) -> Option<Vec<u8>> {
    let (mut head, mut acl) = bytes.split_at_checked(FILESEC_HEAD)?;
    if word(&mut head)? != FILESEC {
        return None;
    }
    let count = word(&mut acl)?;
    let flags = word(&mut acl)?;
    let mut out = flags.to_be_bytes().to_vec();
    out.extend(count.to_be_bytes());
    out.extend(acl);
    macos(&out).then_some(out)
}

/// What `acl_copy_int` reads back as the same ACL.
pub(super) fn macos_to_external(bytes: &[u8]) -> Option<Vec<u8>> {
    let (flags, entries) = macos_entries(bytes)?;
    if entries.len() > MACOS_ENTRIES {
        return None;
    }
    let mut out = FILESEC.to_be_bytes().to_vec();
    out.resize(FILESEC_HEAD, 0);
    out.extend(u32::try_from(entries.len()).ok()?.to_be_bytes());
    out.extend(flags.to_be_bytes());
    out.extend(entries.as_flattened());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};

    #[test]
    fn macos_denials_cover_only_the_rights_the_kernel_expands() {
        use crate::utils::attributes::{encoding::MACOS_ACL, restore::Acl};

        let acl = |entries: &[(u32, u32)]| {
            let mut bytes = [0_u32, u32::try_from(entries.len()).unwrap_or_default()]
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<_>>();
            for (flags, rights) in entries {
                bytes.extend([0; 16]);
                bytes.extend(flags.to_be_bytes());
                bytes.extend(rights.to_be_bytes());
            }
            bytes
        };
        for (rights, delete, children) in [
            (1 << 4, true, false),
            (1 << 2, false, true),
            (1 << 5, false, true),
            (1 << 6, false, true),
            (1 << 8, false, false),  // writeattr
            (1 << 21, true, true),   // generic all
            (1 << 22, false, false), // generic execute
            (1 << 23, true, true),   // generic write
            (1 << 24, false, false), // generic read
        ] {
            let deny = acl(&[(2, rights)]);
            assert!(macos_deny_only(&deny));
            assert_eq!(macos_denies(&deny, MACOS_DELETE), delete);
            assert_eq!(macos_denies(&deny, MACOS_CHANGE_CHILDREN), children);
            let recorded = Acl {
                kind: MACOS_ACL,
                value: &deny,
            };
            assert_eq!(recorded.blocks_staging(), children);
            assert_eq!(recorded.denies_delete(), delete);
            let allow = acl(&[(1, rights)]);
            assert!(!macos_deny_only(&allow));
            assert!(!macos_denies(&allow, MACOS_DELETE | MACOS_CHANGE_CHILDREN));
            let inherit_only = acl(&[(0x100 | 2, rights)]);
            assert!(macos_deny_only(&inherit_only));
            assert!(!macos_denies(
                &inherit_only,
                MACOS_DELETE | MACOS_CHANGE_CHILDREN
            ));
            assert!(!macos_deny_only(&acl(&[(2, rights), (1, rights)])));
        }
        assert!(!macos_deny_only(&[0; 7]));
    }

    fn stored(entries: &[Ace<'_>]) -> Result<Vec<u8>> {
        let mut out = u32::try_from(entries.len())?.to_be_bytes().to_vec();
        for ace in entries {
            push_ace(&mut out, ace).context("ace")?;
        }
        Ok(out)
    }

    fn ace(kind: u32, flags: u32, mask: u32, who: &[u8]) -> Ace<'_> {
        Ace {
            kind,
            flags,
            mask,
            who,
        }
    }

    fn native(tag: u32, id: u32, perm: u32, entry_type: u16, flags: u16) -> FreebsdEntry {
        FreebsdEntry {
            tag,
            id,
            perm,
            entry_type,
            flags,
        }
    }

    /// The numbers are those of sys/acl.h, written out: a swapped pair in the
    /// table must not cancel itself on the way back.
    #[test]
    fn freebsd_nfs4_entries_become_the_stored_numbers_and_come_back() -> Result<()> {
        let entries = [
            native(0x01, NO_ID, 0x0008 | 0x0001, 0x100, 0),
            native(
                0x02,
                1001,
                0x0010 | 0x0020 | 0x0800,
                0x200,
                0x01 | 0x02 | 0x80,
            ),
            native(0x08, 1002, 0x2000 | 0x4000, 0x100, 0x08),
            native(0x04, NO_ID, 0x0040 | 0x0200, 0x400, 0x10),
            native(
                0x40,
                NO_ID,
                0x0080 | 0x0100 | 0x0400 | 0x1000 | 0x8000,
                0x800,
                0x20,
            ),
        ];
        let expected = stored(&[
            ace(0, 0, 0x01 | 0x20, b"OWNER@"),
            ace(1, 0x83, 0x02 | 0x04 | 0x0001_0000, b"1001"),
            ace(0, 0x48, 0x0004_0000 | 0x0008_0000, b"1002"),
            ace(2, 0x10, 0x08 | 0x80, b"GROUP@"),
            ace(
                3,
                0x20,
                0x10 | 0x40 | 0x100 | 0x0002_0000 | 0x0010_0000,
                b"EVERYONE@",
            ),
        ])?;
        assert_eq!(nfs4_from_freebsd(&entries).context("stored")?, expected);
        assert_eq!(nfs4_to_freebsd(&expected).context("native")?, entries);
        Ok(())
    }

    #[test]
    fn an_nfs4_acl_that_freebsd_cannot_hold_is_refused_whole() -> Result<()> {
        // Retention rights exist only in the stored form.
        let retention = stored(&[ace(0, 0, 1, b"OWNER@"), ace(1, 0, 0x200, b"EVERYONE@")])?;
        assert!(nfs4(&retention).is_some());
        assert_eq!(nfs4_to_freebsd(&retention), None);
        let many = vec![ace(0, 0, 1, b"7"); FREEBSD_ENTRIES + 1];
        assert_eq!(nfs4_to_freebsd(&stored(&many)?), None);
        for broken in [
            native(0x10, NO_ID, 8, 0x100, 0),    // a mask has no place here
            native(0x02, NO_ID, 8, 0x100, 0),    // a named user without a number
            native(0x01, NO_ID, 2, 0x100, 0),    // a POSIX right
            native(0x01, NO_ID, 8, 0x300, 0),    // two types at once
            native(0x01, NO_ID, 8, 0x100, 0x40), // the group mark is ours to set
        ] {
            assert_eq!(nfs4_from_freebsd(&[broken]), None, "{broken:?}");
        }
        Ok(())
    }

    #[test]
    fn stored_nfs4_acls_have_one_spelling() -> Result<()> {
        assert_eq!(nfs4(&stored(&[])?), Some(vec![]));
        let good = stored(&[ace(0, 0xff, NFS4_MASK, b"0"), ace(3, 0, 0, b"4294967294")])?;
        assert_eq!(nfs4(&good).map(|entries| entries.len()), Some(2));
        for end in 0..good.len() {
            assert_eq!(nfs4(good.get(..end).context("prefix")?), None);
        }
        assert_eq!(nfs4(&[good, vec![0; 4]].concat()), None);
        for bad in [
            ace(4, 0, 0, b"1"),
            ace(0, 0x100, 0, b"1"),
            ace(0, 0, 0x800, b"1"),
            ace(0, 0, 1 << 31, b"1"),
            ace(0, 0, 0, b""),
            ace(0, 0, 0, b"01"),
            ace(0, 0, 0, b"+1"),
            ace(0, 0, 0, b"4294967295"),
            ace(0, 0, 0, b"owner@"),
            ace(0, 0, 0, b"alice@example.org"),
        ] {
            assert_eq!(nfs4(&stored(&[bad])?), None, "{bad:?}");
        }
        let mut padded = stored(&[ace(0, 0, 0, b"1")])?;
        *padded.last_mut().context("padding")? = 1;
        assert_eq!(nfs4(&padded), None);
        // A count of entries that are not there reserves nothing.
        assert_eq!(nfs4(&u32::MAX.to_be_bytes()), None);
        Ok(())
    }

    #[test]
    fn freebsd_posix_acls_are_stored_as_linux_stores_them() -> Result<()> {
        let entries = [
            native(0x01, NO_ID, 7, 0, 0),
            native(0x02, 20, 5, 0, 0),
            native(0x02, 10, 4, 0, 0),
            native(0x04, NO_ID, 5, 0, 0),
            native(0x10, NO_ID, 5, 0, 0),
            native(0x20, NO_ID, 0, 0, 0),
        ];
        let stored = posix_from_freebsd(&entries).context("stored")?;
        assert_eq!(super::super::posix::mode(&stored), Some(0o750));
        assert_eq!(
            stored.get(..20).context("start")?,
            [
                2, 0, 0, 0, 1, 0, 7, 0, 255, 255, 255, 255, 2, 0, 4, 0, 10, 0, 0, 0
            ]
        );
        let mut sorted = entries;
        sorted.swap(1, 2);
        assert_eq!(posix_to_freebsd(&stored).context("native")?, sorted);
        // Without its mask the named entries would mean something else.
        let unmasked: Vec<_> = entries.into_iter().filter(|e| e.tag != 0x10).collect();
        assert_eq!(posix_from_freebsd(&unmasked), None);
        let nfs4 = [native(0x01, NO_ID, 4, 0x100, 0)];
        assert_eq!(posix_from_freebsd(&nfs4), None);
        Ok(())
    }

    #[test]
    fn macos_acls_change_only_their_frame() -> Result<()> {
        let mut entry = vec![0xab; 16];
        entry.extend(0x0000_0021_u32.to_be_bytes()); // permit, inherited by files
        entry.extend(0x0000_0006_u32.to_be_bytes());
        let mut external = FILESEC.to_be_bytes().to_vec();
        external.extend([0x11; 32]);
        external.extend(1_u32.to_be_bytes());
        external.extend(0x0002_0000_u32.to_be_bytes());
        external.extend(&entry);
        let stored = macos_from_external(&external).context("stored")?;
        let mut expected = 0x0002_0000_u32.to_be_bytes().to_vec();
        expected.extend(1_u32.to_be_bytes());
        expected.extend(&entry);
        assert_eq!(stored, expected);
        external.splice(4..36, [0; 32]);
        assert_eq!(macos_to_external(&stored).context("external")?, external);

        for end in 0..stored.len() {
            assert!(!macos(stored.get(..end).context("prefix")?));
        }
        let mut kind = stored.clone();
        *kind.get_mut(27).context("kind")? = 0x20;
        assert!(!macos(&kind));
        *external.first_mut().context("magic")? = 0;
        assert_eq!(macos_from_external(&external), None);
        let mut many = 0_u32.to_be_bytes().to_vec();
        many.extend(129_u32.to_be_bytes());
        many.extend(entry.repeat(129));
        assert!(macos(&many));
        assert_eq!(macos_to_external(&many), None);
        Ok(())
    }
}
