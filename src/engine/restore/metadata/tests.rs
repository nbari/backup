use super::*;
use crate::engine::restore::{
    output::{Examined, Output, OutputOptions, Settled, Stage},
    tests::extended::{named_acl, wire},
};
use crate::utils::attributes::restore::{ACCESS, DEFAULT};
use std::{ffi::OsString, fs, os::unix::fs::MetadataExt as _};

fn attr(file: &File, name: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut bytes = [0; 256];
    match rustix::fs::fgetxattr(file, name, &mut bytes) {
        Ok(n) => Ok(Some(bytes.get(..n).context("short test buffer")?.to_vec())),
        Err(rustix::io::Errno::NODATA) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn put(file: &File, name: &[u8], bytes: &[u8]) -> Result<()> {
    Ok(rustix::fs::fsetxattr(
        file,
        name,
        bytes,
        rustix::fs::XattrFlags::empty(),
    )?)
}

#[test]
fn an_unreadable_protected_scratch_value_is_reported_and_comparison_continues() -> Result<()> {
    let scratch = tempfile::tempfile()?;
    std::os::unix::fs::FileExt::write_all_at(&scratch, b"x", 0)?;
    let values =
        [(b"security.first".as_slice(), 1), (b"trusted.second", 0)].map(|(name, offset)| {
            restore::Indirect::new(PROTECTED, name.to_vec(), name.to_vec(), offset, 1)
        });
    let file = tempfile::tempfile()?;
    let set = Set::supported(None, Some((scratch, Vec::from(values))))?;
    let mut failures = Vec::new();
    assert!(set.inspect_protected(file.as_fd(), |name| failures.push(name.to_vec())));
    assert_eq!(failures, [b"trusted.second".to_vec()]);
    if rustix::process::geteuid().is_root() {
        let metadata = Metadata {
            record: RestoreAttributes {
                state: u8::try_from(attributes::COMPLETE)?,
                access: u8::try_from(attributes::ABSENT)?,
                system: attributes::SYSTEM,
                ..RestoreAttributes::default()
            },
            set,
            ..Metadata::default()
        };
        let (_, problems) =
            metadata.compare(&file, &wanted(&file)?, &rustix::fs::fstat(&file)?, false);
        let notices = Notices::default();
        notices.note(Path::new("/file"), problems.left_alone());
        assert!(
            notices
                .warnings()
                .join("")
                .contains("could not be read for comparison")
        );
    }
    Ok(())
}

fn metadata(access: u8, default: u8, acl: &[u8], plain: &[(&[u8], &[u8])]) -> Result<Metadata> {
    if access == 0 {
        return Ok(Metadata::default());
    }
    let mut data = vec![1, 1];
    let acls = [(ACCESS, acl), (DEFAULT, acl)]
        .into_iter()
        .zip([access, default])
        .filter_map(|(item, state)| (state == 2).then_some(item));
    for (name, value) in plain.iter().copied().chain(acls) {
        let encoded = wire(1, name, value);
        data.extend_from_slice(encoded.get(2..).context("missing attribute")?);
    }
    Ok(Metadata {
        record: RestoreAttributes {
            state: 1,
            system: 1,
            access,
            default,
            ..RestoreAttributes::default()
        },
        set: if data.len() == 2 {
            Set::default()
        } else {
            Set::checked(data, 1, 0o740, access == 2, default == 2)?
        },
        ..Metadata::default()
    })
}

fn wanted(file: &File) -> Result<Attributes> {
    let stat = rustix::fs::fstat(file)?;
    Ok(Attributes {
        mode: 0o740,
        uid: stat.st_uid,
        gid: stat.st_gid,
        mtime_sec: stat.st_mtime,
        mtime_nsec: u32::try_from(stat.st_mtime_nsec)?,
        birth_time: None,
        flags: crate::utils::file_flags::Observation::Omitted,
    })
}

#[test]
fn existing_directories_fill_only_missing_metadata_unless_overwritten() -> Result<()> {
    let recorded = named_acl(7);
    let mut different = recorded.clone();
    different
        .get_mut(32..36)
        .context("named group")?
        .copy_from_slice(&1003_u32.to_le_bytes());
    // Kept, but closed: it gives a group more than the record does.
    let closed = crate::utils::attributes::restore::access_with_mode(&different, 0o700);
    let default_other = named_acl(6);
    let cases = [
        (0, Some(&different), Some(&different), 0o741, 0o740),
        (1, None, None, 0o700, 0o740),
        (1, Some(&different), Some(&closed), 0o741, 0o700),
        (2, None, Some(&recorded), 0o700, 0o740),
        (2, Some(&recorded), Some(&recorded), 0o740, 0o740),
        (2, Some(&different), Some(&closed), 0o741, 0o700),
        (3, Some(&different), Some(&closed), 0o741, 0o700),
        (3, None, None, 0o700, 0o700),
        (3, None, None, 0o755, 0o700),
    ];
    for overwrite in [false, true] {
        for (state, local, kept, initial, kept_mode) in cases {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("d");
            fs::create_dir(&path)?;
            let file = File::open(&path)?;
            if let Some(local) = local {
                put(&file, ACCESS, local)?;
            }
            set_mode(&file, initial)?;
            let local_default = local
                .filter(|&acl| acl == &recorded)
                .or(local.map(|_| &default_other));
            if let Some(acl) = local_default {
                put(&file, DEFAULT, acl)?;
            }
            put(&file, b"user.local", b"extra")?;
            put(&file, b"user.present", b"local")?;
            let wanted = wanted(&file)?;
            let saved = metadata(
                state,
                state,
                &recorded,
                &[(b"user.missing", b"new"), (b"user.present", b"recorded")],
            )?;
            for pass in 0..2 {
                let output = Output::open(
                    dir.path(),
                    OutputOptions {
                        overwrite,
                        ..OutputOptions::default()
                    },
                )?;
                let names = [OsString::from("d")];
                let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
                if kept == Some(&closed) && pass == 0 {
                    // Before anything is restored into it.
                    assert_eq!(attr(&file, ACCESS)?.as_ref(), kept, "{state} {overwrite}");
                }
                let (settled, _, problems) = output
                    .settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
                let (expected_acl, expected_mode) = if overwrite && state != 0 {
                    (
                        (state == 2).then_some(&recorded),
                        if state == 3 { 0o700 } else { 0o740 },
                    )
                } else {
                    (kept, kept_mode)
                };
                let expected_access = expected_acl.cloned();
                assert_eq!(attr(&file, ACCESS)?, expected_access, "{state} {overwrite}");
                assert_eq!(
                    permissions_of(&rustix::fs::fstat(&file)?),
                    expected_mode,
                    "{state} {overwrite}"
                );
                let replace = overwrite && state != 0;
                let default = if replace {
                    (state == 2).then(|| recorded.clone())
                } else if let Some(acl) = local_default {
                    Some(acl.clone())
                } else {
                    (state == 2).then(|| recorded.clone())
                };
                assert_eq!(attr(&file, DEFAULT)?, default, "{state} {overwrite}");
                check_plain_case(&file, state, replace)?;
                if pass == 1 {
                    assert!(
                        matches!(settled, Settled::Found { changed: false, .. }),
                        "{state} {overwrite}: {settled:?}"
                    );
                }
                if pass == 0 && !overwrite && state != 0 {
                    assert!(problems.differs(), "{state}");
                }
                if !overwrite && state == 3 && local.is_none() {
                    assert_eq!(problems.0 & (ACCESS_LOST | DIFFERENT_ACL), ACCESS_LOST);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn default_acl_is_settled_independently_of_an_absent_access_acl() -> Result<()> {
    for overwrite in [false, true] {
        for state in [1, 2, 3] {
            let dir = tempfile::tempdir()?;
            fs::create_dir(dir.path().join("d"))?;
            let file = File::open(dir.path().join("d"))?;
            let local = named_acl(6);
            let recorded = named_acl(7);
            put(&file, DEFAULT, &local)?;
            set_mode(&file, 0o700)?;
            let saved = metadata(1, state, &recorded, &[])?;
            let wanted = wanted(&file)?;
            let names = ["d".into()];
            let output = Output::open(
                dir.path(),
                OutputOptions {
                    overwrite,
                    ..OutputOptions::default()
                },
            )?;
            let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
            output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
            assert!(attr(&file, ACCESS)?.is_none());
            assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o740);
            assert_eq!(
                attr(&file, DEFAULT)?,
                if overwrite {
                    (state == 2).then_some(recorded)
                } else {
                    Some(local)
                }
            );
        }
    }
    Ok(())
}

/// Beside an ACL that was read, one that was not is never taken for absent:
/// the one on record is given, and for the other nobody gets more.
#[test]
fn an_acl_on_record_is_given_beside_a_lost_one() -> Result<()> {
    for overwrite in [false, true] {
        for (access, default) in [(3, 2), (2, 3)] {
            let dir = tempfile::tempdir()?;
            fs::create_dir(dir.path().join("d"))?;
            let file = File::open(dir.path().join("d"))?;
            set_mode(&file, 0o700)?;
            let recorded = named_acl(7);
            let mut saved = metadata(access, default, &recorded, &[])?;
            saved.record.state = u8::try_from(attributes::INCOMPLETE)?;
            let wanted = wanted(&file)?;
            let names = ["d".into()];
            let output = Output::open(
                dir.path(),
                OutputOptions {
                    overwrite,
                    ..OutputOptions::default()
                },
            )?;
            let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
            let (_, _, problems) =
                output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
            let given = |state| (state == 2).then(|| recorded.clone());
            assert_eq!(attr(&file, ACCESS)?, given(access));
            assert_eq!(attr(&file, DEFAULT)?, given(default));
            let (mode, lost) = if access == 3 {
                (0o700, if overwrite { PRIVATE } else { ACCESS_LOST })
            } else {
                (0o740, DEFAULT_LOST)
            };
            assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), mode);
            assert_eq!(problems.0 & (PRIVATE | ACCESS_LOST | DEFAULT_LOST), lost);
        }
    }
    Ok(())
}

fn check_plain_case(file: &File, state: u8, replace: bool) -> Result<()> {
    for (name, expected) in [
        (
            b"user.present".as_slice(),
            Some(if replace {
                b"recorded".as_slice()
            } else {
                b"local".as_slice()
            }),
        ),
        (
            b"user.local".as_slice(),
            (!replace).then_some(b"extra".as_slice()),
        ),
        (
            b"user.missing".as_slice(),
            (state != 0).then_some(b"new".as_slice()),
        ),
    ] {
        assert_eq!(
            attr(file, name)?.as_deref(),
            expected,
            "{state} {replace} {name:?}"
        );
    }
    Ok(())
}

#[test]
fn extra_attributes_are_only_notices_on_a_directory_not_taken() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("d"))?;
    let file = File::open(dir.path().join("d"))?;
    rustix::fs::fchown(&file, Some(rustix::fs::Uid::from_raw(1002)), None)?;
    put(&file, b"user.extra", b"local")?;
    set_mode(&file, 0o750)?;
    let mut wanted = wanted(&file)?;
    wanted.uid = 1001;
    wanted.mode = 0o750;
    let saved = metadata(1, 1, &[], &[])?;
    let names = ["d".into()];
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    let (settled, _, notes) =
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert!(matches!(settled, Settled::Kept(_)));
    assert_eq!(notes.0, DIFFERENT_PLAIN);
    assert_eq!(attr(&file, b"user.extra")?, Some(b"local".to_vec()));
    Ok(())
}

#[test]
fn directory_admission_checks_effective_acl_grants_only_when_known() -> Result<()> {
    let mut recorded = named_acl(7);
    // Never the user who runs the tests: the entry of an owner grants nothing.
    let stranger = rustix::process::geteuid().as_raw() + 1;
    recorded
        .get_mut(16..20)
        .context("named user")?
        .copy_from_slice(&stranger.to_le_bytes());
    let mut less = recorded.clone();
    less.get_mut(30..32)
        .context("named group rights")?
        .copy_from_slice(&0_u16.to_le_bytes());
    let mut other_group = recorded.clone();
    other_group
        .get_mut(32..36)
        .context("named group")?
        .copy_from_slice(&1003_u32.to_le_bytes());
    let mut owning_group = recorded.clone();
    owning_group
        .get_mut(22..24)
        .context("owning group rights")?
        .copy_from_slice(&4_u16.to_le_bytes());
    let mut named_user = recorded.clone();
    named_user
        .get_mut(14..16)
        .context("named user rights")?
        .copy_from_slice(&4_u16.to_le_bytes());
    let mut masked = recorded.clone();
    masked
        .get_mut(14..16)
        .context("named user rights")?
        .copy_from_slice(&2_u16.to_le_bytes());
    for overwrite in [false, true] {
        for (state, acl, refuses) in [
            (0, &other_group, false),
            (1, &recorded, true),
            (1, &less, false),
            (2, &recorded, false),
            (2, &less, false),
            (2, &other_group, true),
            (2, &owning_group, true),
            (2, &named_user, true),
            (2, &masked, false),
            (3, &other_group, true),
        ] {
            let dir = tempfile::tempdir()?;
            fs::create_dir(dir.path().join("d"))?;
            let file = File::open(dir.path().join("d"))?;
            put(&file, ACCESS, acl)?;
            let saved = metadata(state, 1, &recorded, &[])?;
            let output = Output::open(
                dir.path(),
                OutputOptions {
                    overwrite,
                    ..OutputOptions::default()
                },
            )?;
            let mut wanted = wanted(&file)?;
            let names = [OsString::from("d")];
            let next = Some(std::ffi::OsStr::new("file"));
            let opened = output.prepare_directory(&names, &wanted, next, Some(&saved));
            assert_eq!(
                opened.is_err(),
                refuses,
                "{state} {overwrite} {acl:?}: {opened:?}"
            );
            if refuses && state != 3 {
                assert!(format!("{opened:?}").contains("access ACL"));
            }
            wanted.mode = 0o700;
            assert!(
                output
                    .prepare_directory(&names, &wanted, next, Some(&Metadata::default()))
                    .is_err()
            );
        }
    }
    Ok(())
}

#[test]
fn a_mask_closed_to_the_last_bit_does_not_let_in_whom_an_entry_denied() -> Result<()> {
    let bits = |acl: &mut Vec<u8>, group: u16, mask: u16| -> Result<()> {
        for (at, perm) in [(22..24, group), (30..32, 0), (38..40, mask), (46..48, 1)] {
            acl.get_mut(at)
                .context("rights of an entry")?
                .copy_from_slice(&perm.to_le_bytes());
        }
        Ok(())
    };
    let (mut recorded, mut local) = (named_acl(7), named_acl(7));
    bits(&mut recorded, 4, 4)?;
    bits(&mut local, 0, 1)?;
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("d"))?;
    let file = File::open(dir.path().join("d"))?;
    put(&file, ACCESS, &local)?;
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o711);
    let mut wanted = wanted(&file)?;
    wanted.mode = 0o741;
    let mut saved = metadata(1, 1, &[], &[])?;
    saved.record.access = 2;
    saved.set = Set::checked(wire(1, ACCESS, &recorded), 1, wanted.mode, true, false)?;
    let names = ["d".into()];
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
    let (_, _, notes) =
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert!(notes.differs());
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);

    // Closed on the way, an ACL that differs in the others alone is still
    // another one.
    bits(&mut recorded, 0, 4)?;
    recorded
        .get_mut(46..48)
        .context("rights of the others")?
        .copy_from_slice(&5_u16.to_le_bytes());
    put(&file, ACCESS, &local)?;
    wanted.mode = 0o745;
    saved.set = Set::checked(wire(1, ACCESS, &recorded), 1, wanted.mode, true, false)?;
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    let (_, _, notes) =
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert!(notes.differs());
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
    Ok(())
}

#[test]
fn an_acl_taken_away_during_the_restore_is_given_again_before_its_mode() -> Result<()> {
    let recorded = named_acl(7);
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("d"))?;
    let file = File::open(dir.path().join("d"))?;
    put(&file, ACCESS, &recorded)?;
    let wanted = wanted(&file)?;
    let saved = metadata(2, 1, &recorded, &[])?;
    let names = ["d".into()];
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    rustix::fs::fremovexattr(&file, ACCESS)?;
    set_mode(&file, 0o700)?;
    output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert_eq!(attr(&file, ACCESS)?, Some(recorded));
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o740);
    Ok(())
}

#[test]
fn stopped_restore_leaves_the_prepared_mode_and_rerun_settles_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("d"))?;
    let file = File::open(dir.path().join("d"))?;
    let acl = named_acl(7);
    let mut wanted = wanted(&file)?;
    wanted.mode = 0o700;
    set_mode(&file, 0o755)?;
    let saved = metadata(3, 1, &acl, &[])?;
    let names = ["d".into()];
    let output = Output::open(dir.path(), OutputOptions::default())?;
    output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    drop(output);
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    let (_, _, notes) =
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert_eq!(notes.0, ACCESS_LOST);
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
    assert!(attr(&file, ACCESS)?.is_none());
    Ok(())
}

#[test]
fn read_only_equal_acl_survives_owner_write_after_an_interruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::create_dir(dir.path().join("d"))?;
    let file = File::open(dir.path().join("d"))?;
    put(&file, ACCESS, &named_acl(7))?;
    set_mode(&file, 0o555)?;
    let acl = attr(&file, ACCESS)?.context("access ACL")?;
    let mut wanted = wanted(&file)?;
    wanted.mode = 0o555;
    let saved = Metadata {
        record: RestoreAttributes {
            state: 1,
            system: 1,
            access: 2,
            default: 1,
            ..RestoreAttributes::default()
        },
        set: Set::checked(wire(1, ACCESS, &acl), 1, wanted.mode, true, false)?,
        ..Metadata::default()
    };
    let names = ["d".into()];
    let output = Output::open(dir.path(), OutputOptions::default())?;
    output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    drop(output);
    if rustix::process::geteuid().is_root() {
        set_mode(&file, 0o755)?;
    } else {
        assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o755);
    }
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
    let (_, _, notes) =
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
    assert_eq!(notes.0, 0);
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o555);
    assert_eq!(attr(&file, ACCESS)?, Some(acl));
    Ok(())
}

#[test]
fn a_refused_access_acl_leaves_existing_mode_or_overwrites_it_privately() -> Result<()> {
    for overwrite in [false, true] {
        for initial in [0o700, 0o751, 0o777] {
            let dir = tempfile::tempdir()?;
            fs::create_dir(dir.path().join("d"))?;
            let file = File::open(dir.path().join("d"))?;
            set_mode(&file, initial)?;
            let wanted = wanted(&file)?;
            let recorded = named_acl(7);
            let saved = metadata(2, 2, &recorded, &[])?;
            let names = ["d".into()];
            let output = Output::open(
                dir.path(),
                OutputOptions {
                    overwrite,
                    ..OutputOptions::default()
                },
            )?;
            let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
            restore::REFUSE_ACL_WRITE.set(true);
            let settled =
                output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true);
            restore::REFUSE_ACL_WRITE.set(false);
            let (settled, _, notes) = settled?;
            assert_eq!(attr(&file, ACCESS)?, None);
            assert_eq!(attr(&file, DEFAULT)?, None);
            assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
            assert_eq!(
                notes.0,
                (if overwrite { PRIVATE } else { ACCESS_LOST }) | DEFAULT_LOST
            );
            assert!(
                matches!(settled, Settled::Found { changed, .. } if changed == (initial != 0o700))
            );
        }
    }
    Ok(())
}

#[test]
fn refused_plain_attributes_are_recognized_again_without_replacing_the_file() -> Result<()> {
    let name = b"user.refused";
    let saved = metadata(1, 1, &[], &[(name, b"value")])?;
    for errno in [
        libc::EOPNOTSUPP,
        libc::ENOSPC,
        libc::EDQUOT,
        libc::E2BIG,
        libc::EPERM,
        libc::EACCES,
    ] {
        let dir = tempfile::tempdir()?;
        let output = Output::open(dir.path(), OutputOptions::default())?;
        let names = ["file".into()];
        let Stage::At(stage) = output.stage(&names)? else {
            anyhow::bail!("no stage")
        };
        let file = File::open(dir.path())?;
        let wanted = wanted(&file)?;
        {
            let _refusal = restore::PlainRefusal::at(name, errno);
            let (_, first) = stage.apply_metadata(&wanted, false, &saved)?;
            assert_eq!(first.0 & PLAIN, PLAIN);
            stage.publish(0)?;
            let original = dir.path().join("file").metadata()?;
            drop(output); // A published inode survives its interrupted restore.
            for _ in 0..2 {
                let output = Output::open(dir.path(), OutputOptions::default())?;
                let Examined::File(file) = output.examine(&names, 0)? else {
                    anyhow::bail!("not a file")
                };
                let (same, notes) = file.compare_metadata(&wanted, false, &saved);
                assert!(same && notes.only_plain_differs());
                assert!(file.probe_plain(&output, &names, &saved)?);
                assert_eq!(original.ino(), dir.path().join("file").metadata()?.ino());
            }
        }
    }
    Ok(())
}

#[test]
fn access_acl_takes_priority_over_plain_attributes_that_use_its_space() -> Result<()> {
    let acl = named_acl(7);
    let saved = metadata(
        2,
        1,
        &acl,
        &[(b"user.crowds-acl", b"no room"), (b"user.fits", b"keep")],
    )?;
    let file = tempfile::tempfile()?;
    let wanted = wanted(&file)?;
    restore::SPACE_FOR_ACL.set(true);
    let mut problems = saved.write_plain(file.as_fd(), false)?;
    let result = saved.set_access(&file, &wanted, &rustix::fs::fstat(&file)?, &mut problems);
    restore::SPACE_FOR_ACL.set(false);
    assert_eq!(result?, 0o740);
    assert_eq!(attr(&file, ACCESS)?, Some(acl));
    assert_eq!(attr(&file, b"user.crowds-acl")?, None);
    assert_eq!(
        attr(&file, b"user.fits")?.as_deref(),
        Some(b"keep".as_slice())
    );
    assert_eq!(problems.0, PLAIN);
    Ok(())
}

#[test]
fn a_kept_acl_costs_a_directory_its_set_id_bit_only_when_the_record_is_unknown() -> Result<()> {
    for (state, expected) in [(1, 0o2700), (3, 0o700)] {
        let dir = tempfile::tempdir()?;
        fs::create_dir(dir.path().join("d"))?;
        let file = File::open(dir.path().join("d"))?;
        let local = named_acl(5);
        put(&file, ACCESS, &local)?;
        let mut wanted = wanted(&file)?;
        wanted.mode = 0o2700;
        set_mode(&file, 0o2750)?;
        let saved = metadata(state, 1, &local, &[])?;
        let output = Output::open(dir.path(), OutputOptions::default())?;
        let names = [OsString::from("d")];
        let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&saved))?;
        output.settle_directory_metadata(&names, inode, &wanted, false, &saved, true)?;
        assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), expected);
        assert!(attr(&file, ACCESS)?.is_some());
    }
    Ok(())
}
