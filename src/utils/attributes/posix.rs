//! Linux's little-endian POSIX ACL xattr. The mode of a default ACL is
//! independent of the directory's access mode.

use std::collections::BTreeMap;

pub(crate) const ACCESS: &[u8] = b"system.posix_acl_access";
pub(crate) const DEFAULT: &[u8] = b"system.posix_acl_default";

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

/// The group and other bits that let in nobody whom the ACL kept out: a named
/// user may be in the owning group, and a user or member of a group with an
/// entry of its own is one of the others without it.
pub(super) fn plain_fallback(acl: &[u8]) -> Option<u32> {
    let mode = mode(acl)?;
    let (mut group, mut other) = (7, mode & 7);
    for &entry in entries(acl) {
        let (tag, _, perm) = acl_entry(entry);
        let given = perm & (mode >> 3);
        match tag {
            2 => (group, other) = (group & given, other & given),
            4 => group &= given,
            8 => other &= given,
            _ => {}
        }
    }
    Some((group << 3) | other)
}

/// Whether anybody could do more here than on record. The caller has already
/// checked the ordinary mode, including the owner's permissions.
///
/// Who is in which group is not known, so somebody may be in any of them.
/// Asked is whether there is a user, and groups to be in, whom `current` gives
/// rights that the record refuses to the same person. For that nobody needs
/// more than two groups: one that gives here, and one that refuses on record.
pub(super) fn grants_more(
    current: &[u8],
    current_ids: (u32, u32),
    recorded: Option<&[u8]>,
    recorded_mode: u32,
    recorded_ids: (u32, u32),
) -> bool {
    let Some(current_mode) = mode(current) else {
        return true;
    };
    let now = Rules::of(entries(current), current_mode, current_ids);
    let then = Rules::of(recorded.map_or(&[], entries), recorded_mode, recorded_ids);
    // Rights go together: two entries that give one each do not give both.
    (1..=7).any(|wanted| {
        let refuses = |rights: &Vec<u32>| !rights.iter().any(|&given| given & wanted == wanted);
        let gives = |rights: &Vec<u32>| !refuses(rights);
        let other_refused = then.other & wanted != wanted;
        // Groups that do not give it on record, by whether they are there.
        let a_group_refuses = then.groups.values().any(refuses);
        let refusable = a_group_refuses || other_refused;
        let by_class = now.groups.iter().any(|(gid, rights)| {
            gives(rights)
                && match then.groups.get(gid) {
                    Some(rights) => refuses(rights),
                    None => refusable,
                }
        }) || now.other & wanted == wanted
            && (other_refused
                || then
                    .groups
                    .iter()
                    .any(|(gid, rights)| refuses(rights) && !now.groups.contains_key(gid)));
        let named = |id: &u32| match (now.users.get(id), then.users.get(id)) {
            // The owner here has the rights of the owner.
            _ if *id == current_ids.0 => false,
            (Some(&now), Some(&then)) => now & wanted == wanted && then & wanted != wanted,
            (Some(&now), None) => now & wanted == wanted && refusable,
            (None, Some(&then)) => {
                then & wanted != wanted
                    && (now.other & wanted == wanted || now.groups.values().any(gives))
            }
            (None, None) => false,
        };
        by_class || now.users.keys().chain(then.users.keys()).any(named)
    })
}

/// Linux does not look at an ACL whose mask gives nothing: users and groups
/// with an entry are among the others then, whatever the entry denies.
pub(crate) const SKIPS_CLOSED: bool = super::SYSTEM == super::policy::LINUX;

/// What an ACL gives, the mask applied.
struct Rules {
    /// The owner and the users with an entry of their own.
    users: BTreeMap<u32, u32>,
    /// The owning group and the groups with an entry: what each entry gives.
    groups: BTreeMap<u32, Vec<u32>>,
    other: u32,
}

impl Rules {
    fn of(mut entries: &[[u8; 8]], mode: u32, (uid, gid): (u32, u32)) -> Self {
        let mask = (mode >> 3) & 7;
        if SKIPS_CLOSED && mask == 0 {
            entries = &[];
        }
        let mut rules = Self {
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            other: mode & 7,
        };
        for &entry in entries {
            let (tag, id, perm) = acl_entry(entry);
            match tag {
                2 => {
                    rules.users.insert(id, perm & mask);
                }
                4 => rules.groups.entry(gid).or_default().push(perm & mask),
                8 => rules.groups.entry(id).or_default().push(perm & mask),
                _ => {}
            }
        }
        rules.users.insert(uid, (mode >> 6) & 7);
        if entries.is_empty() {
            rules.groups.insert(gid, vec![mask]);
        }
        rules
    }
}

fn entries(bytes: &[u8]) -> &[[u8; 8]] {
    bytes
        .split_first_chunk::<4>()
        .map_or(&[], |(_, entries)| entries.as_chunks::<8>().0)
}

/// Equal but for what a change of mode, or a restore stopped before it opened
/// the access it gave, leaves: the owner's entry, the mask, and others closed
/// together with the mask.
pub(super) fn same_access(current: &[u8], recorded: &[u8]) -> bool {
    let closed = mode(current).is_some_and(|mode| mode.trailing_zeros() >= 6);
    mode(current).is_some()
        && current.len() == recorded.len()
        && entries(current)
            .iter()
            .zip(entries(recorded))
            .all(|(&a, &b)| {
                a == b
                    || match (acl_entry(a).0, acl_entry(b).0) {
                        (1, 1) | (16, 16) => true,
                        (32, 32) => closed,
                        _ => false,
                    }
            })
}

/// The ACL that chmod would leave on this inode.
pub(super) fn with_mode(acl: &[u8], mode: u32) -> Vec<u8> {
    let masked = entries(acl).iter().any(|&entry| acl_entry(entry).0 == 16);
    let mut acl = acl.to_vec();
    if let Some((_, entries)) = acl.split_first_chunk_mut::<4>() {
        for entry in entries.as_chunks_mut::<8>().0 {
            let bits = match acl_entry(*entry).0 {
                1 => mode >> 6,
                4 if !masked => mode >> 3,
                16 => mode >> 3,
                32 => mode,
                _ => continue,
            };
            if let Some(slot) = entry.get_mut(2..4) {
                slot.copy_from_slice(&(u16::try_from(bits & 7).unwrap_or_default()).to_le_bytes());
            }
        }
    }
    acl
}

fn acl_entry([t0, t1, p0, p1, i0, i1, i2, i3]: [u8; 8]) -> (u16, u32, u32) {
    (
        u16::from_le_bytes([t0, t1]),
        u32::from_le_bytes([i0, i1, i2, i3]),
        u32::from(u16::from_le_bytes([p0, p1])),
    )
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

    #[test]
    fn a_plain_mode_lets_in_nobody_whom_the_acl_kept_out() {
        const NONE: u32 = u32::MAX;
        let acl = |user, group, named, mask, other| {
            encode(&[
                (1, 6, NONE),
                (2, user, 1001),
                (4, group, NONE),
                (8, named, 1002),
                (16, mask, NONE),
                (32, other, NONE),
            ])
        };
        for (acl, bits) in [
            (acl(7, 5, 7, 7, 4), 0o54),
            (acl(0, 4, 4, 7, 4), 0o00),
            (acl(4, 6, 0, 7, 4), 0o40),
            (acl(7, 6, 7, 4, 7), 0o44),
            (encode(&[(1, 6, NONE), (4, 4, NONE), (32, 4, NONE)]), 0o44),
        ] {
            assert_eq!(plain_fallback(&acl), Some(bits), "{bits:03o}");
        }
        assert_eq!(plain_fallback(b"bad"), None);
    }

    #[test]
    fn an_acl_closed_by_a_stopped_restore_is_still_the_recorded_one() {
        let acl = |user, mask, other| {
            encode(&[
                (1, 7, u32::MAX),
                (2, user, 10),
                (4, 5, u32::MAX),
                (16, mask, u32::MAX),
                (32, other, u32::MAX),
            ])
        };
        let recorded = acl(5, 5, 5);
        assert!(same_access(&with_mode(&recorded, 0o700), &recorded));
        assert!(same_access(&acl(5, 1, 5), &recorded));
        assert!(!same_access(&acl(5, 5, 0), &recorded));
        assert!(!same_access(&acl(4, 0, 0), &recorded));
    }

    /// What one person may do, as POSIX.1e says it: the oracle.
    fn may(acl: &[(u16, u16, u32)], ids: (u32, u32), uid: u32, gids: &[u32], wanted: u16) -> bool {
        let of = |tag| acl.iter().find(|entry| entry.0 == tag).map(|entry| entry.1);
        let mask = of(16).unwrap_or(7);
        let has = |perm: u16| perm & wanted == wanted;
        if uid == ids.0 {
            return of(1).is_some_and(has);
        }
        if SKIPS_CLOSED && mask == 0 {
            return if gids.contains(&ids.1) {
                false
            } else {
                of(32).is_some_and(has)
            };
        }
        if let Some(entry) = acl.iter().find(|entry| entry.0 == 2 && entry.2 == uid) {
            return has(entry.1 & mask);
        }
        let mut matching = acl
            .iter()
            .filter(|&&(tag, _, id)| {
                tag == 4 && gids.contains(&ids.1) || tag == 8 && gids.contains(&id)
            })
            .peekable();
        if matching.peek().is_some() {
            return matching.any(|entry| has(entry.1 & mask));
        }
        of(32).is_some_and(has)
    }

    #[test]
    fn more_is_granted_exactly_when_somebody_in_some_groups_may_do_more() -> anyhow::Result<()> {
        const NONE: u32 = u32::MAX;
        const USERS: [u32; 4] = [1, 2, 3, 9];
        const GROUPS: [u32; 3] = [11, 12, 13];
        // A fixed sequence of numbers without a pattern (xorshift).
        let mut seed = 0x9e37_79b9_u32;
        let mut next = |below: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed >> 8) % below
        };
        let mut counts = [0_u32; 2];
        for _ in 0..60_000 {
            let mut acl = |plain: bool| {
                let mut perm = || u16::try_from(next(8));
                let mut acl = vec![(1, 7, NONE)];
                let (user, group, named, mask, other) =
                    (perm()?, perm()?, perm()?, perm()?, perm()?);
                let (uid, gid) = (2 + next(2), 11 + next(3));
                if !plain {
                    acl.push((2, user, uid));
                }
                acl.push((4, group, NONE));
                if !plain {
                    acl.extend([(8, named, gid), (16, mask, NONE)]);
                }
                acl.push((32, other, NONE));
                anyhow::Ok((acl, (1 + next(2), 11 + next(2))))
            };
            let (now, now_ids) = acl(false)?;
            let (then, then_ids) = acl(true)?;
            let (full, full_ids) = acl(false)?;
            for (then, then_ids, plain) in [
                (&then, then_ids, true),
                (&full, full_ids, false),
                (&now, now_ids, false),
            ] {
                let expected = USERS.iter().filter(|&&uid| uid != now_ids.0).any(|&uid| {
                    (0..8_usize).any(|set| {
                        let gids: Vec<u32> = GROUPS
                            .iter()
                            .enumerate()
                            .filter(|(bit, _)| set & (1 << bit) != 0)
                            .map(|(_, &gid)| gid)
                            .collect();
                        (1..=7).any(|wanted| {
                            may(&now, now_ids, uid, &gids, wanted)
                                && !may(then, then_ids, uid, &gids, wanted)
                        })
                    })
                });
                let raw = encode(then);
                let found = grants_more(
                    &encode(&now),
                    now_ids,
                    (!plain).then_some(raw.as_slice()),
                    mode(&raw).unwrap_or_default(),
                    then_ids,
                );
                assert_eq!(
                    found, expected,
                    "{now:?} {now_ids:?} over {then:?} {then_ids:?}"
                );
                if std::ptr::eq(then, &raw const now) {
                    assert!(!found, "the same ACL again");
                }
                if let Some(count) = counts.get_mut(usize::from(found)) {
                    *count += 1;
                }
            }
        }
        assert!(counts.iter().all(|&count| count > 10_000), "{counts:?}");
        Ok(())
    }

    #[test]
    fn named_grants_respect_recorded_owner_group_and_denials() {
        let (owner, group, mask, other) = (
            (1, 7, u32::MAX),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 4, u32::MAX),
        );
        let live = encode(&[
            owner,
            (2, 4, 10),
            (4, 0, u32::MAX),
            (8, 4, 20),
            mask,
            (32, 0, u32::MAX),
        ]);
        assert!(!grants_more(&live, (11, 21), None, 0o740, (10, 20)));
        assert!(grants_more(&live, (11, 21), None, 0o740, (12, 20)));
        assert!(grants_more(&live, (11, 21), None, 0o740, (10, 22)));
        // User 10 may be in the owning group, which had nothing on record.
        let live = |user| encode(&[owner, (2, user, 10), (4, 0, u32::MAX), mask, other]);
        let recorded = encode(&[
            owner,
            (4, 0, u32::MAX),
            (8, 4, 30),
            (16, 4, u32::MAX),
            (32, 4, u32::MAX),
        ]);
        assert!(grants_more(
            &live(4),
            (11, 21),
            Some(&recorded),
            0o744,
            (11, 21)
        ));
        assert!(!grants_more(
            &live(0),
            (11, 21),
            Some(&recorded),
            0o744,
            (11, 21)
        ));
        // The same in the other direction: the entry on record kept user 10
        // from what the owning group has.
        let without = encode(&[owner, group, (8, 0, 30), mask, (32, 0, u32::MAX)]);
        let denied = encode(&[
            owner,
            (2, 0, 10),
            group,
            (8, 0, 30),
            mask,
            (32, 0, u32::MAX),
        ]);
        assert!(grants_more(
            &without,
            (11, 21),
            Some(&denied),
            0o740,
            (11, 21)
        ));
        assert!(!grants_more(
            &denied,
            (11, 21),
            Some(&without),
            0o740,
            (11, 21)
        ));
        assert!(grants_more(
            b"unknown",
            (11, 21),
            Some(&denied),
            0o740,
            (11, 21)
        ));
        // A redundant entry of the live owner, who is another user on record.
        let own = encode(&[owner, (2, 4, 11), group, mask, other]);
        assert!(!grants_more(&own, (11, 21), None, 0o744, (12, 21)));
        assert!(grants_more(&own, (13, 21), None, 0o740, (12, 21)));
        let harmless = encode(&[owner, (2, 4, 14), group, mask, other]);
        assert!(!grants_more(
            &harmless,
            (11, 21),
            Some(&own),
            0o744,
            (12, 21)
        ));
        let live = encode(&[owner, group, (8, 4, 20), mask, other]);
        let denied_user = encode(&[owner, (2, 0, 10), group, (8, 4, 20), mask, other]);
        let denied_group = encode(&[owner, group, (8, 0, 22), mask, other]);
        assert!(grants_more(
            &live,
            (11, 21),
            Some(&denied_user),
            0o744,
            (11, 21)
        ));
        assert!(grants_more(
            &live,
            (11, 21),
            Some(&denied_group),
            0o744,
            (11, 21)
        ));
    }
}
