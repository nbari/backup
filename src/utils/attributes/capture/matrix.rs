//! Every combination of outcomes that one look can have, for the tests that
//! follow what a capture records.

use super::{tests::acl, *};

pub(crate) struct Case {
    pub label: String,
    pub directory: bool,
    pub look: Snapshot,
}

/// The mode of every entry: the group bits are the mask of [`acl`], whose
/// owning group has nothing.
pub(crate) const MODE: u32 = 0o640;

const CAPABILITY_VALUE: [u8; 20] = [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// What a name answers: its value, or why it has none.
type Names = &'static [(&'static [u8], Result<(), u8>)];

const LISTINGS: [(&str, Names); 18] = [
    ("nothing", &[]),
    ("kept", &[(b"user.a", Ok(()))]),
    ("ignored", &[(b"security.selinux", Ok(()))]),
    (
        "kept, ignored",
        &[(b"user.a", Ok(())), (b"security.selinux", Ok(()))],
    ),
    ("refused", &[(b"user.b", Err(REFUSED))]),
    ("over the limit", &[(b"user.b", Err(LIMIT))]),
    ("other", &[(b"system.foo", Ok(()))]),
    ("ACL kind", &[(b"system.richacl", Ok(()))]),
    (
        "kept, refused",
        &[(b"user.a", Ok(())), (b"user.b", Err(REFUSED))],
    ),
    (
        "kept, over the limit",
        &[(b"user.a", Ok(())), (b"user.b", Err(LIMIT))],
    ),
    (
        "kept, other",
        &[(b"user.a", Ok(())), (b"system.foo", Ok(()))],
    ),
    (
        "kept, ACL kind",
        &[(b"user.a", Ok(())), (b"system.richacl", Ok(()))],
    ),
    (
        "ignored, refused",
        &[(b"security.selinux", Ok(())), (b"user.b", Err(REFUSED))],
    ),
    (
        "ignored, other",
        &[(b"security.selinux", Ok(())), (b"system.foo", Ok(()))],
    ),
    (
        "ignored, ACL kind",
        &[(b"security.selinux", Ok(())), (b"system.richacl", Ok(()))],
    ),
    ("capability", &[(policy::CAPABILITY_NAME, Ok(()))]),
    (
        "capability, ignored",
        &[
            (policy::CAPABILITY_NAME, Ok(())),
            (b"security.selinux", Ok(())),
        ],
    ),
    (
        "capability, kept",
        &[(policy::CAPABILITY_NAME, Ok(())), (b"user.a", Ok(()))],
    ),
];

fn plains() -> Vec<(&'static str, Plain)> {
    let mut plains: Vec<_> = LISTINGS
        .into_iter()
        .map(|(label, names)| {
            let listed = names.iter().map(|(name, _)| *name).collect();
            let plain = read_plain(Ok(listed), |name, _| {
                let answer = names
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map_or(Err(REFUSED), |(_, answer)| *answer);
                answer.map(|()| {
                    Some(if name == policy::CAPABILITY_NAME {
                        CAPABILITY_VALUE.to_vec()
                    } else {
                        vec![1]
                    })
                })
            });
            (label, plain)
        })
        .collect();
    for (label, code) in [("unsupported", libc::EOPNOTSUPP), ("unlisted", libc::EIO)] {
        plains.push((label, unlisted(&io::Error::from_raw_os_error(code), None)));
    }
    plains
}

fn acl_outcomes(kind: u8) -> [(&'static str, Acl); 7] {
    [
        ("absent", Acl::Absent),
        ("found", Acl::Found(kind, acl())),
        ("unsupported", Acl::Unsupported),
        ("refused", Acl::Unknown(REFUSED)),
        ("unstable", Acl::Unknown(UNSTABLE)),
        ("over the limit", Acl::Unknown(LIMIT)),
        ("of a kind", Acl::Unknown(ACL_KIND)),
    ]
}

/// A look at a file and at a directory for each listing, each outcome of
/// their ACLs, confirmed and not, and with the capability withheld; and the
/// looks that failed as a whole.
pub(crate) fn cases() -> Vec<Case> {
    let mut expected = Observed::default();
    expected.attributes.mode = MODE;
    let mut cases = Vec::new();
    for directory in [false, true] {
        let defaults = if directory { 7 } else { 1 };
        for access in 0..7 {
            for default in 0..defaults {
                for confirmed in [true, false] {
                    for (listing, plain) in plains() {
                        let (Some((access_label, access)), Some((default_label, default))) = (
                            acl_outcomes(POSIX_ACCESS).into_iter().nth(access),
                            acl_outcomes(POSIX_DEFAULT).into_iter().nth(default),
                        ) else {
                            continue;
                        };
                        let kind = if directory { "directory" } else { "file" };
                        let unconfirmed = if confirmed { "" } else { ", not confirmed" };
                        let label = format!(
                            "{kind}: {listing}; access {access_label}{unconfirmed}; default {default_label}"
                        );
                        let look =
                            assemble(plain, (access, default), expected, directory, confirmed);
                        let mut withheld = look.clone();
                        withheld.withhold_capability();
                        if withheld != look {
                            cases.push(Case {
                                label: format!("{label}; capability withheld"),
                                directory,
                                look: withheld,
                            });
                        }
                        cases.push(Case {
                            label,
                            directory,
                            look,
                        });
                    }
                }
            }
        }
        for bit in [LIMIT, REFUSED, UNSTABLE] {
            cases.push(Case {
                label: format!("failed with {bit}, directory {directory}"),
                directory,
                look: Snapshot::failed(directory, bit),
            });
        }
    }
    cases
}
