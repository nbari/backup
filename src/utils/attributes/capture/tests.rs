use super::*;
use anyhow::{Context, Result};
use rustix::fs::{XattrFlags, fremovexattr, fsetxattr};
use std::{cell::Cell, fs::File, os::fd::AsFd};

pub(super) fn acl() -> Vec<u8> {
    let mut raw = 2_u32.to_le_bytes().to_vec();
    for (tag, mode, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 4, 12_345),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        raw.extend(tag.to_le_bytes());
        raw.extend(mode.to_le_bytes());
        raw.extend(id.to_le_bytes());
    }
    raw
}

#[test]
fn revoked_acl_is_not_kept_even_when_every_stat_field_matches() -> Result<()> {
    let file = tempfile::tempfile()?;
    fsetxattr(&file, posix::ACCESS, &acl(), XattrFlags::empty())?;
    let observed = Observed::of(&file.metadata()?);
    let reads = Cell::new(0);
    let removed = Cell::new(None);
    let look = stable(
        || Ok(observed),
        Plain::default,
        || {
            reads.set(reads.get() + 1);
            if reads.get() == 2 {
                removed.set(Some(fremovexattr(&file, posix::ACCESS)));
            }
            acls(file.as_fd(), false)
        },
        || Acl::Absent,
        observed,
        false,
        true,
    );
    removed.take().context("second ACL probe was not made")??;
    assert_eq!(look.access, ABSENT);
    assert!(look.data.is_none());
    assert_eq!(reads.get(), 4);
    Ok(())
}

#[test]
fn directory_activity_does_not_invalidate_the_default_acl() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fd = File::open(dir.path())?;
    fsetxattr(&fd, posix::DEFAULT, &acl(), XattrFlags::empty())?;
    assert_eq!(value(fd.as_fd(), posix::DEFAULT, VALUE), Ok(Some(acl())));
    let observed = Observed::of(&fd.metadata()?);
    let mut changed = observed;
    changed.signature.nlink += 1;
    changed.attributes.mtime_nsec ^= 1;
    changed.signature.ctime_ns += 1;
    let reads = Cell::new(0);
    let look = stable(
        || {
            reads.set(reads.get() + 1);
            Ok(if reads.get() == 1 { observed } else { changed })
        },
        || plain(fd.as_fd(), None),
        || acls(fd.as_fd(), true),
        || Acl::Absent,
        observed,
        true,
        true,
    );
    assert_eq!(look.default, RECORDED);
    assert_eq!(
        reads.get(),
        2,
        "directory activity does not break the bracket"
    );
    Ok(())
}

#[test]
fn directory_access_absence_cannot_describe_a_different_owner_group_or_mode() {
    let recorded = Observed::default();
    for attributes in [
        crate::utils::stat::Attributes {
            mode: 0o700,
            ..recorded.attributes
        },
        crate::utils::stat::Attributes {
            uid: 42,
            ..recorded.attributes
        },
        crate::utils::stat::Attributes {
            gid: 42,
            ..recorded.attributes
        },
    ] {
        let actual = Observed {
            attributes,
            ..recorded
        };
        let look = stable(
            || Ok(actual),
            Plain::default,
            || (Acl::Absent, Acl::Absent),
            || Acl::Absent,
            recorded,
            true,
            true,
        );
        assert_eq!(
            (look.access, look.default, look.missing),
            (UNKNOWN, ABSENT, UNSTABLE)
        );
    }
}

#[test]
fn continuous_appends_with_unchanged_attributes_do_not_make_acl_absence_unknown() {
    let recorded = Observed::default();
    let stat = Cell::new(recorded);
    let values = Cell::new(0);
    let look = |changing| {
        stable(
            || {
                let mut now = stat.get();
                now.signature.size += 1;
                now.signature.ctime_ns += 1;
                stat.set(now);
                Ok(now)
            },
            || {
                values.set(values.get() + 1);
                read_plain(Ok(vec![b"user.x"]), |_, _| {
                    Ok(Some(vec![if changing { values.get() } else { 42 }]))
                })
            },
            || (Acl::Absent, Acl::Absent),
            || Acl::Absent,
            recorded,
            false,
            true,
        )
    };
    let stable = look(false);
    assert_eq!(
        (stable.access, stable.state, stable.missing),
        (ABSENT, COMPLETE, 0)
    );
    let unstable = look(true);
    assert_eq!((unstable.access, unstable.missing), (UNKNOWN, UNSTABLE));
    assert!(unstable.data.is_none());
}

#[test]
fn oversized_name_list_does_not_hide_an_independent_acl() -> Result<()> {
    let file = tempfile::tempfile()?;
    fsetxattr(&file, posix::ACCESS, &acl(), XattrFlags::empty())?;
    assert_eq!(value(file.as_fd(), posix::ACCESS, VALUE), Ok(Some(acl())));
    let observed = Observed::of(&file.metadata()?);
    let look = stable(
        || Ok(observed),
        || {
            read_plain(
                Err(reason(&io::Error::from_raw_os_error(libc::E2BIG))),
                |_, _| Err(REFUSED),
            )
        },
        || acls(file.as_fd(), false),
        || Acl::Absent,
        observed,
        false,
        true,
    );
    assert_eq!((look.missing, look.access), (LIMIT, RECORDED));
    assert!(look.reusable());
    Ok(())
}

#[test]
fn capture_sorts_named_acl_ids_without_accepting_duplicates() -> Result<()> {
    let raw = |user, group| {
        let mut raw = 2_u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, 0, 85),
            (2, 4, user),
            (4, 0, u32::MAX),
            (8, 0, 87),
            (8, 4, group),
            (16, 4, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            raw.extend(tag.to_le_bytes());
            raw.extend(perm.to_le_bytes());
            raw.extend(id.to_le_bytes());
        }
        raw
    };
    let mut recorded = Observed::default();
    recorded.attributes.mode = 0o640;
    let capture = |bytes| {
        assemble(
            Plain::default(),
            (Acl::Found(POSIX_ACCESS, bytes), Acl::Absent),
            recorded,
            false,
            true,
        )
    };
    let unsorted = raw(80_u32, 82_u32);
    assert!(
        posix::mode(&unsorted).is_none(),
        "stored order remains strict"
    );
    let look = capture(unsorted);
    assert_eq!((look.access, look.missing), (RECORDED, 0));
    let data = look.data.context("no canonical ACL")?;
    assert_eq!(encoding::check(&data)?, (1, Some(0o640), false));
    for duplicate in [raw(85, 82), raw(80, 87)] {
        let look = capture(duplicate);
        assert_eq!((look.access, look.missing), (UNKNOWN, REFUSED));
        assert!(look.data.is_none());
    }
    Ok(())
}

#[test]
fn catalog_budget_leaves_out_the_last_inline_items() {
    let names: Vec<_> = (0..140).map(|i| format!("user.{i:03}")).collect();
    let look = read_plain(Ok(names.iter().map(String::as_bytes).collect()), |_, _| {
        Ok(Some(vec![0; VALUE]))
    });
    assert_eq!(look.missing, LIMIT);
    assert_eq!(look.kept.len(), 127);
    assert!(look.kept.contains_key(&(XATTR, b"user.126".to_vec())));
    assert!(!look.kept.contains_key(&(XATTR, b"user.127".to_vec())));
}

#[test]
fn a_300_kib_value_costs_only_its_catalog_framing() -> Result<()> {
    let value = vec![7; 300 * 1024];
    let plain = read_plain(Ok(vec![b"user.large"]), |_, limit| {
        Ok((value.len() <= limit).then(|| value.clone()))
    });
    assert_eq!(plain.missing, 0);
    let look = assemble(
        plain,
        (Acl::Absent, Acl::Absent),
        Observed::default(),
        false,
        true,
    );
    let framed = encoding::catalog::captured_items(
        look.system,
        None,
        &look.indirect,
        |index, bytes, staged| {
            use std::io::Read;
            assert_eq!(index, 0);
            assert!(bytes.is_none());
            let mut content = Vec::new();
            staged
                .context("missing captured value")?
                .reader()
                .read_to_end(&mut content)?;
            assert_eq!(content, value);
            Ok(())
        },
    )?;
    assert_eq!(framed.len(), 4 + 13 + b"user.large".len());
    Ok(())
}

#[test]
fn protected_names_are_read_and_local_labels_are_ignored() -> Result<()> {
    let names = vec![
        &b"security.capability"[..],
        b"security.selinux",
        b"security.ima",
        b"security.evm",
        b"security.SMACK64",
        b"trusted.SGI_ACL_FILE",
        b"trusted.SGI_ACL_DEFAULT",
        b"trusted.name",
        b"user.overlay.test",
        b"system.nfs4_acl",
        b"system.richacl",
        b"system.cifs_acl",
        b"system.smb3_acl",
        b"user.plain",
    ];
    let mut queried = Vec::new();
    let capability = [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let plain = read_plain(Ok(names), |name, _| {
        queried.push(name.to_vec());
        Ok(Some(if name == policy::CAPABILITY_NAME {
            capability.to_vec()
        } else {
            vec![0]
        }))
    });
    assert_eq!(
        queried,
        [
            policy::CAPABILITY_NAME,
            b"trusted.name",
            nfs4::NAME,
            b"user.plain"
        ]
        .map(<[u8]>::to_vec)
    );
    let look = assemble(
        plain,
        (Acl::Absent, Acl::Absent),
        Observed::default(),
        false,
        true,
    );
    assert_eq!(look.missing, ACL_KIND);
    let bytes = look.data.as_deref().context("attributes")?;
    assert!(
        encoding::members(bytes)
            .any(|item| item == (PROTECTED, policy::CAPABILITY_NAME, &capability))
    );
    assert!(encoding::members(bytes).any(|item| item == (PROTECTED, b"trusted.name", &[0])));
    assert_eq!(look.access, UNKNOWN);
    assert!(look.data.is_some() && look.reusable());
    Ok(())
}

#[test]
fn a_refused_security_value_marks_the_entry_and_keeps_other_values() -> Result<()> {
    let plain = read_plain(
        Ok(vec![b"security.readable", b"security.refused"]),
        |name, _| {
            if name == b"security.readable" {
                Ok(Some(b"kept".to_vec()))
            } else {
                Err(REFUSED)
            }
        },
    );
    let look = assemble(
        plain,
        (Acl::Absent, Acl::Absent),
        Observed::default(),
        false,
        true,
    );
    assert_eq!(look.missing, REFUSED);
    assert_eq!(look.state, INCOMPLETE);
    assert_eq!(look.attrs_state, State::Unreadable);
    let data = look.data.as_deref().context("attributes")?;
    assert_eq!(
        encoding::members(data).collect::<Vec<_>>(),
        [(
            PROTECTED,
            b"security.readable".as_slice(),
            b"kept".as_slice()
        )]
    );
    Ok(())
}

#[test]
fn listed_nfs4_acl_compares_raw_bytes_and_omits_only_mode_only_values() {
    let owner = b"\0\0\0\x02\0\0\0\0\0\0\0\0\0\x02\0\x81\0\0\0\x06OWNER@\0\0\
\0\0\0\0\0\0\0\0\0\x02\0\x80\0\0\0\x09EVERYONE@\0\0\0";
    let mut observed = Observed::default();
    observed.attributes.mode = 0o400;
    let look = |first: &[u8], second: &[u8]| {
        stable(
            || Ok(observed),
            || {
                read_plain(Ok(vec![nfs4::NAME]), |_, limit| {
                    assert_eq!(limit, VALUE);
                    Ok(Some(first.to_vec()))
                })
            },
            || (Acl::Absent, Acl::Absent),
            || Acl::Found(NFS4_ACL, second.to_vec()),
            observed,
            false,
            true,
        )
    };
    assert_eq!(
        (look(owner, owner).access, look(owner, owner).missing),
        (ABSENT, 0)
    );
    assert_eq!(
        (look(b"bad", b"bad").access, look(b"bad", b"bad").missing),
        (UNKNOWN, ACL_KIND)
    );
    assert_eq!(
        (look(owner, b"bad").access, look(owner, b"bad").missing),
        (UNKNOWN, ACL_KIND | UNSTABLE)
    );
}

/// A lost value is recorded first, and those that were read are kept beside it.
/// A name that is ignored by rule is no loss.
#[test]
fn a_lost_value_is_told_beside_those_that_were_read() {
    let mut observed = Observed::default();
    observed.attributes.mode = 0o640;
    let refusing = |name: &[u8], _| {
        if name == b"user.b" {
            Err(REFUSED)
        } else {
            Ok(Some(vec![1]))
        }
    };
    for (beside, expected) in [
        (&b"user.b"[..], State::Unreadable),
        (b"system.foo", State::Unreadable),
        (b"security.selinux", State::Present),
    ] {
        let plain = read_plain(Ok(vec![&b"user.a"[..], beside]), refusing);
        let look = assemble(plain, (Acl::Absent, Acl::Absent), observed, false, true);
        assert_eq!(
            (look.attrs_state, look.acl_state, look.data.is_some()),
            (expected, State::Absent, true),
            "{}",
            beside.escape_ascii()
        );
    }
}

#[test]
fn capture_outcomes_keep_distinct_metadata_states() {
    use crate::utils::file_flags::Observation::{self, Known, Omitted as FlagsOmitted};
    use State::{Absent, Omitted, Present, Unreadable, Unsupported};
    let mut observed = Observed::default();
    observed.attributes.mode = 0o640;
    let listing = |names| read_plain(Ok(names), |_, _| Ok(Some(vec![1])));
    let unavailable = Plain {
        unsupported: true,
        ..Plain::default()
    };
    let scenarios = [
        (
            "observed absent",
            Plain::default(),
            Acl::Absent,
            Known(0),
            (Absent, Absent, Absent),
        ),
        (
            "captured",
            listing(vec![b"user.keep"]),
            Acl::Found(POSIX_ACCESS, acl()),
            Known(1),
            (Present, Present, Present),
        ),
        (
            "unsupported filesystem",
            unavailable,
            Acl::Unsupported,
            Observation::Unsupported,
            (Unsupported, Unsupported, Unsupported),
        ),
        (
            "failed reads",
            read_plain(Err(REFUSED), |_, _| Ok(None)),
            Acl::Unknown(REFUSED),
            Observation::Unreadable,
            (Unreadable, Unreadable, Unreadable),
        ),
        (
            "ignored security name",
            listing(vec![b"security.selinux"]),
            Acl::Absent,
            FlagsOmitted,
            (Omitted, Absent, Omitted),
        ),
        (
            "ignored overlay name",
            listing(vec![b"trusted.overlay.opaque"]),
            Acl::Absent,
            FlagsOmitted,
            (Omitted, Absent, Omitted),
        ),
        (
            "unlisted name and ACL type",
            listing(vec![b"system.foo"]),
            Acl::Unknown(ACL_KIND),
            FlagsOmitted,
            (Unreadable, Unreadable, Omitted),
        ),
        (
            "attribute and ACL size limits",
            read_plain(Err(LIMIT), |_, _| Ok(None)),
            Acl::Unknown(LIMIT),
            Known(0),
            (Unreadable, Unreadable, Absent),
        ),
        (
            "ACL read failed with no ordinary attributes",
            Plain::default(),
            Acl::Unknown(REFUSED),
            Known(0),
            (Absent, Unreadable, Absent),
        ),
        (
            "attribute read failed with no ACL",
            read_plain(Err(REFUSED), |_, _| Ok(None)),
            Acl::Absent,
            Known(0),
            (Unreadable, Absent, Absent),
        ),
    ];
    for (label, plain, acl, flags, expected) in scenarios {
        let snapshot = assemble(plain, (acl, Acl::Absent), observed, false, true);
        assert_eq!(
            (
                snapshot.attrs_state,
                snapshot.acl_state,
                State::of_flags(flags)
            ),
            expected,
            "{label}"
        );
    }
    let failed = Snapshot::failed(true, UNSTABLE);
    assert_eq!(
        (failed.attrs_state, failed.acl_state),
        (Unreadable, Unreadable)
    );
}

#[test]
fn an_nfs4_acl_that_says_more_than_the_mode_is_saved_as_it_is() -> Result<()> {
    // Users 1001 may not write; the owner may.
    let acl = b"\0\0\0\x02\0\0\0\x01\0\0\0\0\0\0\0\x06\0\0\0\x041001\
\0\0\0\0\0\0\0\0\0\x16\x01\xbf\0\0\0\x06OWNER@\0\0";
    let read = |_: &[u8], _| Ok(Some(acl.to_vec()));
    let missing = io::Error::from_raw_os_error(libc::EIO);
    let no_list = io::Error::from_raw_os_error(libc::EOPNOTSUPP);
    let unread = assemble(
        unlisted(&missing, Some(Acl::Unknown(REFUSED))),
        (Acl::Unsupported, Acl::Unsupported),
        Observed::default(),
        true,
        true,
    );
    assert_eq!((unread.access, unread.data), (UNKNOWN, None));
    let mut posix = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1_u16, 0_u16, u32::MAX),
        (2, 0, 1001),
        (4, 0, u32::MAX),
        (16, 0, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        posix.extend(tag.to_le_bytes());
        posix.extend(perm.to_le_bytes());
        posix.extend(id.to_le_bytes());
    }
    let kept = assemble(
        unlisted(&no_list, Some(Acl::Unknown(REFUSED))),
        (Acl::Found(POSIX_ACCESS, posix), Acl::Absent),
        Observed::default(),
        true,
        true,
    );
    assert_eq!((kept.access, kept.missing), (RECORDED, 0));
    for (plain, lacks) in [
        (read_plain(Ok(vec![nfs4::NAME]), read), 0),
        (
            unlisted(&missing, Some(Acl::Found(NFS4_ACL, acl.to_vec()))),
            REFUSED,
        ),
        (
            unlisted(&no_list, Some(Acl::Found(NFS4_ACL, acl.to_vec()))),
            0,
        ),
    ] {
        let look = assemble(
            plain,
            (Acl::Unsupported, Acl::Unsupported),
            Observed::default(),
            true,
            true,
        );
        assert_eq!(
            (look.access, look.acl_state, look.missing),
            (RECORDED, State::Present, lacks)
        );
        let data = look.data.context("no ACL")?;
        assert_eq!(
            encoding::members(&data).collect::<Vec<_>>(),
            [(NFS4_ACL, &b""[..], &acl[..])]
        );
    }
    // One that belongs to a name nobody could look at again.
    let named = b"\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0\x05a@b.c\0\0\0";
    let look = assemble(
        read_plain(Ok(vec![nfs4::NAME]), |_, _| Ok(Some(named.to_vec()))),
        (Acl::Unsupported, Acl::Absent),
        Observed::default(),
        false,
        true,
    );
    assert_eq!((look.access, look.missing), (UNKNOWN, ACL_KIND));
    assert!(look.data.is_none());
    Ok(())
}

/// One state speaks for both ACLs of a directory: it says that everything was
/// saved only when nothing was lost, and what was read is kept beside a loss.
#[test]
fn an_unread_acl_of_a_directory_is_told_beside_one_that_was_read() -> Result<()> {
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for tag in [1_u16, 4, 32] {
        acl.extend(tag.to_le_bytes());
        acl.extend(0_u16.to_le_bytes());
        acl.extend(u32::MAX.to_le_bytes());
    }
    let access = || Acl::Found(POSIX_ACCESS, acl.clone());
    let default = || Acl::Found(POSIX_DEFAULT, acl.clone());
    let lost = Acl::Unknown;
    for (acls, confirmed, kept, expected) in [
        (
            (Acl::Absent, default()),
            true,
            POSIX_DEFAULT,
            State::Present,
        ),
        ((access(), Acl::Absent), true, POSIX_ACCESS, State::Present),
        (
            (lost(REFUSED), default()),
            true,
            POSIX_DEFAULT,
            State::Unreadable,
        ),
        (
            (lost(UNSTABLE), default()),
            true,
            POSIX_DEFAULT,
            State::Unreadable,
        ),
        (
            (lost(LIMIT), default()),
            true,
            POSIX_DEFAULT,
            State::Unreadable,
        ),
        (
            (access(), default()),
            false,
            POSIX_DEFAULT,
            State::Unreadable,
        ),
        (
            (access(), lost(REFUSED)),
            true,
            POSIX_ACCESS,
            State::Unreadable,
        ),
    ] {
        let look = assemble(Plain::default(), acls, Observed::default(), true, confirmed);
        assert_eq!(look.acl_state, expected);
        assert_eq!(
            look.acl_state == State::Present,
            look.access != UNKNOWN && look.default != UNKNOWN
        );
        let data = look.data.context("the ACL that was read is lost")?;
        assert_eq!(
            encoding::members(&data).collect::<Vec<_>>(),
            [(kept, &b""[..], &acl[..])]
        );
    }
    Ok(())
}
