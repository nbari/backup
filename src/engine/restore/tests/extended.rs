use super::*;
use crate::utils::attributes::restore::{self as xattrs, ACCESS, DEFAULT};
use anyhow::Context as _;
use rustix::fs::{XattrFlags, fgetxattr, fremovexattr, fsetxattr};
use std::{
    fs::OpenOptions,
    os::{
        fd::AsFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    process::Command,
};

pub(in crate::engine::restore) fn named_acl(owner: u16) -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, mode, id) in [
        (1u16, owner, u32::MAX),
        (2, 0, 1001),
        (4, 0, u32::MAX),
        (8, 6, 1002),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(mode.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    acl
}

pub(in crate::engine::restore) fn wire(system: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
    let (kind, name) = match name {
        ACCESS => (2, &[][..]),
        DEFAULT => (3, &[][..]),
        name => (1, name),
    };
    let mut bytes = vec![
        1,
        system,
        kind,
        u8::try_from(name.len()).unwrap_or_default(),
    ];
    bytes.extend(u32::try_from(value.len()).unwrap_or_default().to_le_bytes());
    bytes.extend(name);
    bytes.extend(value);
    bytes
}

fn set(file: &File, name: &[u8], value: &[u8]) -> Result<()> {
    Ok(fsetxattr(file, name, value, XattrFlags::empty())?)
}

fn value(file: &File, name: &[u8]) -> Result<Vec<u8>> {
    let mut storage = [0; 256];
    let count = fgetxattr(file, name, &mut storage)?;
    Ok(storage
        .get(..count)
        .context("attribute too large for fixture")?
        .to_vec())
}

fn mode(path: &Path) -> Result<u32> {
    Ok(path.metadata()?.permissions().mode() & 0o7777)
}

fn db(fx: &Fixture) -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open(fx.cfg.join("t.db"))?)
}

#[tokio::test]
async fn round_trip_read_only_file_and_directory_acls_attributes_and_set_id() -> Result<()> {
    let fx = backup(1)?;
    fx.put("d/file", b"round trip")?;
    let directory = File::open(fx.src.join("d"))?;
    let file = File::open(fx.src.join("d/file"))?;
    let acl = named_acl(4);
    set(&directory, b"user.dir", b"directory")?;
    set(&directory, ACCESS, &named_acl(7))?;
    set(&directory, DEFAULT, &named_acl(7))?;
    set(&file, b"user.file", b"file")?;
    set(&file, ACCESS, &acl)?;
    file.set_permissions(fs::Permissions::from_mode(0o4440))?;
    fx.run().await?;

    let out = fx.out("round-trip");
    let report = fx.restore_all(&out).await?;
    assert!(
        report.is_complete() && report.metadata_warnings.is_empty(),
        "{report:#?}"
    );
    let restored_path = fx.restored(&out, "d/file");
    let restored = File::open(&restored_path)?;
    assert_eq!(fs::read(&restored_path)?, b"round trip");
    assert_eq!(value(&restored, b"user.file")?, b"file");
    assert_eq!(value(&restored, ACCESS)?, acl);
    assert_eq!(mode(&restored_path)?, 0o4440);
    let dir = File::open(fx.restored(&out, "d"))?;
    assert_eq!(value(&dir, b"user.dir")?, b"directory");
    assert_eq!(value(&dir, DEFAULT)?, named_acl(7));
    assert_eq!(value(&dir, ACCESS)?, named_acl(7));
    Ok(())
}

#[tokio::test]
async fn differs_on_repeat_until_overwrite_replaces_the_file() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"unchanged")?;
    let source = File::open(fx.src.join("file"))?;
    set(&source, b"user.test", b"recorded")?;
    set(&source, ACCESS, &named_acl(6))?;
    fx.run().await?;
    let out = fx.out("repeat");
    assert!(fx.restore_all(&out).await?.is_complete());
    let path = fx.restored(&out, "file");
    let file = File::open(&path)?;
    set(&file, b"user.test", b"local")?;
    let mut other = named_acl(6);
    // Same permission bits and timestamp, another named user.
    other
        .get_mut(16..20)
        .context("named user ID")?
        .copy_from_slice(&1003u32.to_le_bytes());
    set(&file, ACCESS, &other)?;

    let report = fx.restore_all(&out).await?;
    assert_eq!(report.existing, [path_of(&fx, "file")]);
    assert_eq!(report.metadata_warnings.len(), 2);
    assert!(
        report
            .metadata_warnings
            .iter()
            .all(|warning| warning.contains("left alone"))
    );
    assert_eq!(value(&file, b"user.test")?, b"local");
    assert_eq!(value(&file, ACCESS)?, other);

    let report = fx.restore(&out, None, None, true).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(report.metadata_warnings.is_empty(), "{report:#?}");
    let file = File::open(&path)?;
    assert_eq!(value(&file, b"user.test")?, b"recorded");
    assert_eq!(value(&file, ACCESS)?, named_acl(6));
    Ok(())
}

#[tokio::test]
async fn settling_an_incomplete_directory_keeps_unrecorded_plain_names() -> Result<()> {
    let fx = backup(1)?;
    fs::create_dir(fx.src.join("dir"))?;
    set(
        &File::open(fx.src.join("dir"))?,
        b"user.captured",
        b"on record",
    )?;
    fx.run().await?;
    db(&fx)?.execute(
        "UPDATE Entries SET attrs_capture=2, attrs_missing=1 WHERE name=?1 AND kind='dir'",
        [b"dir".as_slice()],
    )?;

    let out = fx.out("directory");
    assert!(fx.restore_all(&out).await?.is_complete());
    let dir = File::open(fx.restored(&out, "dir"))?;
    set(&dir, b"user.captured", b"changed")?;
    set(&dir, b"user.unrecorded", b"local")?;

    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(value(&dir, b"user.captured")?, b"changed");
    assert_eq!(value(&dir, b"user.unrecorded")?, b"local");
    Ok(())
}

#[tokio::test]
async fn an_unavailable_file_does_not_widen_a_kept_directory_acl() -> Result<()> {
    let fx = backup(1)?;
    let content = b"unavailable";
    fx.put("d/file", content)?;
    let source_dir = File::open(fx.src.join("d"))?;
    set(&source_dir, b"user.recorded", b"make the absent ACL known")?;
    fx.run().await?;
    fs::remove_file(fx.pack(0, content)?)?;

    let out = fx.out("failed");
    let path = fx.restored(&out, "d");
    fs::create_dir_all(&path)?;
    let file = File::open(&path)?;
    let acl = named_acl(7);
    set(&file, ACCESS, &acl)?;
    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete());
    assert_eq!(mode(&path)?, 0o740);
    assert_eq!(value(&file, ACCESS)?, acl);
    Ok(())
}

#[tokio::test]
async fn uncaptured_and_empty_attributes_allow_one_restored_inode() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let fx = backup(1)?;
    fx.put("a", b"one inode")?;
    fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
    fx.run().await?;
    let conn = db(&fx)?;
    conn.execute_batch(
        "UPDATE Entries SET attrs_id=NULL, attrs_capture=0, attrs_system=NULL,
         attrs_missing=0, access_acl=0, default_acl=0 WHERE kind='file'",
    )?;
    fs::hard_link(fx.src.join("a"), fx.src.join("c"))?;
    fx.run().await?;
    conn.execute(
        "UPDATE Entries SET attrs_capture=1, attrs_system=1, access_acl=1 WHERE name=?1",
        [b"c".as_slice()],
    )?;

    let out = fx.out("uncaptured-links");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(report.linked, 2);
    let first = fx.restored(&out, "a").metadata()?.ino();
    for name in ["b", "c"] {
        assert_eq!(fx.restored(&out, name).metadata()?.ino(), first);
    }
    let repeat = fx.restore_all(&out).await?;
    assert_eq!(repeat.already, 3, "{repeat:#?}");
    assert!(repeat.metadata_warnings.is_empty(), "{repeat:#?}");
    Ok(())
}

#[tokio::test]
async fn a_file_with_unrecorded_attributes_keeps_its_local_attributes_and_acl() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"unrecorded attributes")?;
    let source = fx.src.join("file");
    fs::set_permissions(&source, fs::Permissions::from_mode(0o640))?;
    fx.run().await?;
    db(&fx)?.execute_batch(
        "UPDATE Entries SET attrs_id=NULL, attrs_capture=0, attrs_system=NULL,
         attrs_missing=0, access_acl=0, default_acl=0 WHERE kind='file'",
    )?;
    let out = fx.out("uncaptured-acl");
    assert!(fx.restore_all(&out).await?.is_complete());
    let file = File::open(fx.restored(&out, "file"))?;
    let acl = named_acl(6);
    set(&file, ACCESS, &acl)?;
    set(&file, b"user.local", b"untouched")?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(report.already, 1);
    assert!(report.metadata_warnings.is_empty(), "{report:#?}");
    assert_eq!(value(&file, ACCESS)?, acl);
    assert_eq!(value(&file, b"user.local")?, b"untouched");
    Ok(())
}

#[tokio::test]
async fn overwrite_writes_attributes_before_settling_read_only_directory_mode() -> Result<()> {
    let fx = backup(1)?;
    fx.put("d/file", b"read-only directory")?;
    let source = File::open(fx.src.join("d"))?;
    set(&source, b"user.wanted", b"recorded")?;
    source.set_permissions(fs::Permissions::from_mode(0o555))?;
    fx.run().await?;
    let out = fx.out("overwrite-read-only");
    let path = fx.restored(&out, "d");
    fs::create_dir_all(&path)?;
    let file = File::open(&path)?;
    set(&file, b"user.extra", b"remove")?;
    file.set_permissions(fs::Permissions::from_mode(0o555))?;
    for pass in 0..2 {
        let report = fx.restore(&out, None, None, true).await?;
        assert!(report.is_complete(), "{report:#?}");
        assert_eq!(mode(&path)?, 0o555);
        assert_eq!(value(&file, b"user.wanted")?, b"recorded");
        assert_eq!(
            fgetxattr(&file, b"user.extra".as_slice(), &mut [0; 1]),
            Err(rustix::io::Errno::NODATA)
        );
        if pass == 1 {
            assert!(report.metadata_warnings.is_empty(), "{report:#?}");
            assert_eq!(report.others_given, 0);
        }
    }
    file.set_permissions(fs::Permissions::from_mode(0o755))?;
    source.set_permissions(fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[tokio::test]
async fn a_restore_resumes_and_repeats_when_the_volume_refuses_an_attribute() -> Result<()> {
    use crate::engine::restore::stop::{Point, STOP, Stop};
    use std::os::unix::fs::MetadataExt as _;
    let fx = backup(1)?;
    let content = b"kept, even without its attribute";
    fx.put("file", content)?;
    let name = b"user.refused-on-restore";
    set(&File::open(fx.src.join("file"))?, name, b"recorded")?;
    fx.run().await?;
    fs::hard_link(fx.pack(0, content)?, fx.cfg.join("saved-pack"))?;
    for errno in [
        libc::EOPNOTSUPP,
        libc::ENOSPC,
        libc::EDQUOT,
        libc::E2BIG,
        libc::EPERM,
        libc::EACCES,
    ] {
        let out = fx.out(&format!("refused-{errno}"));
        let refusal = xattrs::PlainRefusal::at(name, errno);
        let stop = Stop::at(Point::Placed(0));
        {
            let mut restoring = Box::pin(STOP.scope(stop.clone(), fx.restore_all(&out)));
            tokio::select! {
                () = stop.reached.notified() => {}
                result = &mut restoring => anyhow::bail!("restore did not interrupt: {result:?}"),
            }
        }
        let path = fx.restored(&out, "file");
        assert_eq!(fs::read(&path)?, content);
        assert!(value(&File::open(&path)?, name).is_err());
        let inode = path.metadata()?.ino();
        let pack = fx.pack(0, content)?;
        fs::remove_file(&pack)?;
        for _ in 0..2 {
            let report = fx.restore_all(&out).await?;
            assert!(report.is_complete(), "{errno}: {report:#?}");
            assert_eq!(report.already, 1);
            assert_eq!(report.metadata_warnings.len(), 1);
            assert!(
                report
                    .metadata_warnings
                    .iter()
                    .any(|notice| notice.contains("could not be given"))
            );
            assert_eq!(path.metadata()?.ino(), inode);
        }
        set(&File::open(&path)?, name, b"local value")?;
        let report = fx.restore_all(&out).await?;
        assert_eq!(report.existing, [fx.src.join("file")]);
        assert!(
            report
                .metadata_warnings
                .iter()
                .any(|notice| notice.contains("left alone"))
        );
        assert_eq!(value(&File::open(&path)?, name)?, b"local value");
        drop(refusal);
        let report = fx.restore_all(&out).await?;
        assert_eq!(report.existing, [fx.src.join("file")]);
        fs::hard_link(fx.cfg.join("saved-pack"), pack)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_selected_set_id_does_not_adopt_reused_catalog_bytes() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"selected contents")?;
    set(
        &File::open(fx.src.join("file"))?,
        b"user.example",
        b"original",
    )?;
    fx.run().await?;
    let selection = select(&fx.cfg, "t", None, None)?.context("no selection")?;
    let replacement = crate::utils::attributes::encoding::catalog::captured(
        &wire(1, b"user.example", b"replacement"),
        |_, _| unreachable!(),
    )?;
    db(&fx)?.execute(
        "UPDATE AttributeSets SET data=?1, hash=?2",
        rusqlite::params![replacement, blake3::hash(&replacement).as_bytes()],
    )?;

    let out = fx.out("pinned");
    let report = restore(
        selection,
        fx.words()?,
        &RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(!report.is_complete(), "{report:#?}");
    assert_eq!(report.unread_attribute_sets, [path_of(&fx, "file")]);
    let got = fx.restored(&out, "file");
    assert_eq!(fs::read(&got)?, b"selected contents");
    assert_eq!(mode(&got)?, 0o600);
    assert_eq!(
        fgetxattr(File::open(&got)?, b"user.example".as_slice(), &mut [0; 64]),
        Err(rustix::io::Errno::NODATA)
    );
    Ok(())
}

fn path_of(fx: &Fixture, name: &str) -> PathBuf {
    fx.src.join(name)
}

#[tokio::test]
async fn a_revoked_acl_is_not_reissued_for_a_carried_file() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backup(1)?;
    fx.put("closed/file", b"carried content")?;
    let dir = fx.src.join("closed");
    let file = File::open(dir.join("file"))?;
    set(&file, ACCESS, &named_acl(6))?;
    fx.run().await?;
    fremovexattr(&file, ACCESS)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
    let result = fx.run().await;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    result?;

    let old = fx.out("seen");
    assert!(fx.restore(&old, None, Some(1), false).await?.is_complete());
    assert_eq!(
        value(&File::open(fx.restored(&old, "closed/file"))?, ACCESS)?,
        named_acl(6)
    );
    let out = fx.out("carried");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    let path = fx.restored(&out, "closed/file");
    assert_eq!(mode(&path)?, 0o600);
    assert!(xattrs::acl_absent(
        File::open(&path)?.as_fd(),
        xattrs::Slot::Access
    ));
    assert_eq!(fs::read(&path)?, b"carried content");
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|warning| warning.contains("access ACL"))
    );
    Ok(())
}

/// The named user 1001 has `named`, which is the mask too, and the owning
/// group nothing.
fn closed_to_its_group(owner: u16, named: u16) -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, mode, id) in [
        (1u16, owner, u32::MAX),
        (2, named, 1001),
        (4, 0, u32::MAX),
        (16, named, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(mode.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    acl
}

/// The group bits of a mode with an ACL are its mask. A name carried to
/// another system has lost the ACL, so nobody gets what only the mask says.
/// What had none keeps its mode.
#[tokio::test]
async fn an_acl_lost_to_another_system_does_not_open_its_mask_to_the_group() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backup(1)?;
    let closed = fx.src.join("closed");
    for name in ["acl", "noted", "plain"] {
        fx.put(&format!("closed/{name}"), name.as_bytes())?;
        fs::set_permissions(closed.join(name), fs::Permissions::from_mode(0o640))?;
    }
    for name in ["acl-dir", "default-dir", "plain-dir"] {
        fs::create_dir(closed.join(name))?;
        fs::set_permissions(closed.join(name), fs::Permissions::from_mode(0o750))?;
    }
    let open = |name| File::open(closed.join(name));
    set(&open("acl")?, ACCESS, &closed_to_its_group(6, 4))?;
    set(&open("noted")?, b"user.note", b"of the first system")?;
    set(&open("acl-dir")?, ACCESS, &closed_to_its_group(7, 5))?;
    set(&open("default-dir")?, DEFAULT, &closed_to_its_group(7, 5))?;
    assert_eq!(mode(&closed.join("acl"))?, 0o640);
    assert_eq!(mode(&closed.join("acl-dir"))?, 0o750);
    fx.run().await?;
    db(&fx)?.execute_batch(
        "UPDATE Versions SET system='freebsd';
         UPDATE Entries SET attrs_system=3 WHERE attrs_system IS NOT NULL;",
    )?;
    fx.catalog()?.check()?;

    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000))?;
    let result = fx.run().await;
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700))?;
    result?;
    fx.catalog()?.check()?;

    let recovered = fx.out("recovered");
    crate::engine::create::make_config_dir(&recovered)?;
    crate::engine::recover::Recovery::begin(&recovered, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("destination")?),
            None,
            || Ok(zeroize::Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    // One state speaks for both ACLs in an image: beside the lost default ACL
    // the access ACL is unknown after a recovery, which is narrower.
    let mut wrong = Vec::new();
    let mut reports = Vec::new();
    for (cfg, default_dir) in [(&fx.cfg, "750"), (&recovered, "700")] {
        let out = fx.out(&format!("out-{default_dir}"));
        let report = restore(
            select(cfg, "t", None, Some(2))?.context("second version")?,
            fx.words()?,
            &RestoreOptions {
                temp_dir: None,
                into: out.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:#?}");
        for (name, expected) in [
            ("acl", "600"),
            ("acl-dir", "700"),
            ("default-dir", default_dir),
            ("noted", "640"),
            ("plain", "640"),
            ("plain-dir", "750"),
        ] {
            let found = mode(&fx.restored(&out, &format!("closed/{name}")))?;
            if format!("{found:o}") != expected {
                wrong.push(format!(
                    "{}: {name} has {found:o}, not {expected}",
                    cfg.display()
                ));
            }
        }
        reports.push(report);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    for report in reports {
        let told = |kind: &str, name: &str| {
            report
                .metadata_warnings
                .iter()
                .any(|warning| warning.contains(kind) && warning.contains(name))
        };
        for (kind, name) in [
            ("access ACL could not be given", "closed/acl"),
            ("access ACL could not be given", "closed/acl-dir"),
            ("default ACL could not be given", "closed/default-dir"),
            ("the source recorded incomplete attributes", "closed/noted"),
        ] {
            assert!(told(kind, name), "{kind}, {name}: {report:#?}");
        }
        assert!(!told("", "closed/plain"), "{report:#?}");
    }
    assert_eq!(fx.catalog()?.current_missing_attributes()?, 4);
    Ok(())
}

/// The catalog of `fx`, and the one that a recovery builds from its
/// destination.
async fn with_its_recovery(fx: &Fixture) -> Result<[PathBuf; 2]> {
    let recovered = fx.out("recovered");
    crate::engine::create::make_config_dir(&recovered)?;
    crate::engine::recover::Recovery::begin(&recovered, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("destination")?),
            None,
            || Ok(zeroize::Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    Ok([fx.cfg.clone(), recovered])
}

/// The groups a directory can have before it is filled: the one on record,
/// and another one of the restorer, if there is one.
fn groups_found() -> Result<Vec<Option<rustix::fs::Gid>>> {
    let own = rustix::process::getegid();
    let other = rustix::process::getgroups()?
        .into_iter()
        .find(|group| *group != own);
    Ok(std::iter::once(None).chain(other.map(Some)).collect())
}

/// A directory of the restorer that is there without the ACL: the mode it was
/// found with says nothing of the group it is given now. An ACL that was lost
/// leaves it to its owner, as one that cannot be given does. Where none was on
/// record it takes the mode on record.
#[tokio::test]
async fn a_lost_acl_does_not_leave_the_mode_found_to_the_group() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let mut wrong = Vec::new();
    for other_system in [false, true] {
        let fx = backup(1)?;
        let closed = fx.src.join("closed");
        for name in ["acl-dir", "plain-dir"] {
            fx.put(&format!("closed/{name}/file"), name.as_bytes())?;
            fs::set_permissions(closed.join(name), fs::Permissions::from_mode(0o750))?;
        }
        set(
            &File::open(closed.join("acl-dir"))?,
            ACCESS,
            &closed_to_its_group(7, 5),
        )?;
        fx.run().await?;
        if other_system {
            db(&fx)?.execute_batch(
                "UPDATE Versions SET system='freebsd';
                 UPDATE Entries SET attrs_system=3 WHERE attrs_system IS NOT NULL;",
            )?;
        }
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000))?;
        let result = fx.run().await;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700))?;
        result?;

        for (from, cfg) in with_its_recovery(&fx).await?.iter().enumerate() {
            for group in groups_found()? {
                for overwrite in [false, true] {
                    let regrouped = group.is_some();
                    let case = format!("{other_system}-{from}-{regrouped}-{overwrite}");
                    let out = fx.out(&format!("out-{case}"));
                    for name in ["acl-dir", "plain-dir"] {
                        let path = fx.restored(&out, &format!("closed/{name}"));
                        fs::create_dir_all(&path)?;
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
                        rustix::fs::chown(&path, None, group)?;
                    }
                    let options = RestoreOptions {
                        temp_dir: None,
                        into: out.clone(),
                        overwrite,
                        wider_modes: false,
                    };
                    for pass in 0..2 {
                        let selection = select(cfg, "t", None, Some(2))?.context("version")?;
                        let report = restore(selection, fx.words()?, &options).await?;
                        assert!(report.is_complete(), "{case}: {report:#?}");
                        for (name, expected) in [("acl-dir", 0o700), ("plain-dir", 0o750)] {
                            let found = mode(&fx.restored(&out, &format!("closed/{name}")))?;
                            if found != expected {
                                wrong.push(format!("{case}, pass {pass}: {name} {found:o}"));
                            }
                        }
                        assert!(
                            report
                                .metadata_warnings
                                .iter()
                                .any(|told| told.contains("access ACL could not be given")),
                            "{case}: {report:#?}"
                        );
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    Ok(())
}

/// Above what is selected a directory is used as it is, or not at all: with a
/// lost ACL, not while its mode opens it to more than its owner.
#[tokio::test]
async fn a_lost_acl_refuses_a_wider_directory_above_the_selection() -> Result<()> {
    for (state, lost) in [
        ("access_acl=3, attrs_id=NULL", true),
        (
            "attrs_capture=0, access_acl=0, default_acl=0, attrs_id=NULL",
            false,
        ),
        ("access_acl=1, attrs_id=NULL", false),
    ] {
        let fx = backup(1)?;
        fx.put("d/file", b"below")?;
        let source = fx.src.join("d");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o750))?;
        set(&File::open(&source)?, ACCESS, &closed_to_its_group(7, 5))?;
        fx.run().await?;
        db(&fx)?.execute(
            &format!("UPDATE Entries SET {state} WHERE kind='dir' AND name=x'64'"),
            [],
        )?;
        let out = fx.out("out");
        let path = fx.restored(&out, "d");
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
        let target = source.join("file");
        let report = fx
            .restore(&out, Some(target.as_os_str()), None, false)
            .await?;
        assert_eq!(report.is_complete(), !lost, "{state}: {report:#?}");
        assert_eq!(path.join("file").exists(), !lost, "{state}");
        assert_eq!(mode(&path)?, 0o750, "{state}");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        let report = fx
            .restore(&out, Some(target.as_os_str()), None, false)
            .await?;
        assert!(report.is_complete(), "{state}: {report:#?}");
        assert_eq!(fs::read(path.join("file"))?, b"below");
    }
    Ok(())
}

#[tokio::test]
async fn unknown_acl_or_invalid_set_does_not_hold_back_content() -> Result<()> {
    let fx = backup(1)?;
    for name in ["unknown", "malformed", "wrong-owner", "foreign"] {
        fx.put(name, name.as_bytes())?;
    }
    for name in ["malformed", "wrong-owner"] {
        set(&File::open(fx.src.join(name))?, ACCESS, &named_acl(6))?;
    }
    fx.run().await?;
    let conn = db(&fx)?;
    conn.execute_batch(
        "UPDATE Entries SET attrs_capture=2, attrs_system=1, access_acl=3, attrs_missing=4,
         mode=2464 WHERE name=x'756e6b6e6f776e';
         UPDATE Entries SET uid=4294967295 WHERE name=x'77726f6e672d6f776e6572';",
    )?;
    let malformed = [1u8, 1, 3];
    conn.execute(
        "INSERT INTO AttributeSets(hash,data) VALUES (?1,?2)",
        rusqlite::params![blake3::hash(&malformed).as_bytes(), malformed],
    )?;
    conn.execute(
        "UPDATE Entries SET attrs_id=?1 WHERE name=?2",
        rusqlite::params![conn.last_insert_rowid(), b"malformed"],
    )?;
    let foreign = crate::utils::attributes::encoding::catalog::captured(
        &wire(2, b"user.foreign", b"not for this system"),
        |_, _| unreachable!(),
    )?;
    conn.execute(
        "INSERT INTO AttributeSets(hash,data) VALUES (?1,?2)",
        rusqlite::params![blake3::hash(&foreign).as_bytes(), foreign],
    )?;
    conn.execute(
        "UPDATE Entries SET attrs_capture=1, attrs_system=2, access_acl=1,
        attrs_state=1, attrs_id=?1 WHERE name=?2",
        rusqlite::params![conn.last_insert_rowid(), b"foreign"],
    )?;

    let out = fx.out("fallback");
    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete(), "{report:#?}");
    assert_eq!(report.unread_attribute_sets, [path_of(&fx, "malformed")]);
    for name in ["unknown", "malformed", "wrong-owner", "foreign"] {
        let path = fx.restored(&out, name);
        assert_eq!(fs::read(&path)?, name.as_bytes());
        if name != "foreign" {
            assert_eq!(mode(&path)?, 0o600, "{name}");
            assert!(xattrs::acl_absent(
                File::open(&path)?.as_fd(),
                xattrs::Slot::Access
            ));
        }
    }
    assert_eq!(
        fgetxattr(
            File::open(fx.restored(&out, "foreign"))?,
            b"user.foreign".as_slice(),
            &mut [0; 64]
        ),
        Err(rustix::io::Errno::NODATA)
    );
    assert_eq!(report.metadata_warnings.len(), 4);
    assert_eq!(report.not_owned.len(), 1);
    Ok(())
}

#[tokio::test]
async fn links_with_different_attributes_are_copied_from_the_same_content() -> Result<()> {
    let fx = backup(1)?;
    fx.put("a", b"linked bytes")?;
    fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
    fx.put("other", b"not linked")?;
    set(&File::open(fx.src.join("a"))?, b"user.test", b"a")?;
    set(&File::open(fx.src.join("other"))?, b"user.test", b"b")?;
    fx.run().await?;
    db(&fx)?.execute(
        "UPDATE Entries SET attrs_id=(SELECT attrs_id FROM Entries WHERE name=?1)
        WHERE name=?2",
        rusqlite::params![b"other", b"b"],
    )?;

    let out = fx.out("apart");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(report.metadata_warnings.len(), 1);
    let a = fx.restored(&out, "a");
    let b = fx.restored(&out, "b");
    assert_ne!(a.metadata()?.ino(), b.metadata()?.ino());
    assert_eq!(value(&File::open(&a)?, b"user.test")?, b"a");
    assert_eq!(value(&File::open(&b)?, b"user.test")?, b"b");
    assert_eq!(fs::read(&b)?, b"linked bytes");
    fs::remove_file(&b)?;
    fs::remove_file(fx.pack(0, b"linked bytes")?)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_ne!(a.metadata()?.ino(), b.metadata()?.ino());
    assert_eq!(value(&File::open(&b)?, b"user.test")?, b"b");
    Ok(())
}

#[tokio::test]
async fn interrupted_restore_keeps_the_verified_acl_on_repeat() -> Result<()> {
    use crate::engine::restore::stop::{Point, STOP, Stop};
    let fx = backup(1)?;
    fx.put("file", b"restored before interruption")?;
    set(&File::open(fx.src.join("file"))?, ACCESS, &named_acl(6))?;
    fx.run().await?;
    let out = fx.out("interrupted");
    let stop = Stop::at(Point::Placed(0));
    {
        let restore = STOP.scope(stop.clone(), fx.restore_all(&out));
        tokio::pin!(restore);
        tokio::select! {
            result = &mut restore => anyhow::bail!("restore did not interrupt: {result:?}"),
            ready = tokio::time::timeout(std::time::Duration::from_secs(10), stop.reached.notified()) => ready?,
        }
    }
    let path = fx.restored(&out, "file");
    assert_eq!(value(&File::open(&path)?, ACCESS)?, named_acl(6));
    fs::remove_file(fx.pack(0, b"restored before interruption")?)?;
    let report = fx.restore_all(&out).await?;
    assert_eq!(report.already, 1, "{report:#?}");
    assert!(report.is_complete());
    Ok(())
}

#[test]
fn mapped_acl_read_probe() -> Result<()> {
    if let Some(path) = std::env::var_os("BACKUP_TEST_ACL_READ") {
        let read = File::open(&path);
        if std::env::var_os("BACKUP_TEST_ACL_DENIED").is_some() {
            assert_eq!(
                read.err().context("unexpected access")?.kind(),
                ErrorKind::PermissionDenied
            );
        } else {
            read?;
            assert_eq!(
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .err()
                    .context("unexpected write access")?
                    .kind(),
                ErrorKind::PermissionDenied
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn mapped_ids_receive_only_the_recorded_acl_access() -> Result<()> {
    if !rustix::process::geteuid().is_root()
        || !mapped("/proc/self/uid_map", 1001)?
        || !mapped("/proc/self/uid_map", 1002)?
        || !mapped("/proc/self/gid_map", 1001)?
        || !mapped("/proc/self/gid_map", 1002)?
    {
        return Ok(());
    }
    let fx = backup(1)?;
    fs::set_permissions(fx.tmp.path(), fs::Permissions::from_mode(0o711))?;
    fs::set_permissions(&fx.src, fs::Permissions::from_mode(0o755))?;
    fx.put("file", b"acl access")?;
    let source = File::open(fx.src.join("file"))?;
    rustix::fs::fchown(&source, None, Some(rustix::fs::Gid::from_raw(1001)))?;
    set(&source, ACCESS, &named_acl(6))?;
    source.set_permissions(fs::Permissions::from_mode(0o4640))?;
    fx.run().await?;
    let out = fx.out("mapped");
    assert!(fx.restore_all(&out).await?.is_complete());
    let path = fx.restored(&out, "file");
    assert_eq!(path.metadata()?.gid(), 1001);
    assert_eq!(mode(&path)?, 0o4640);
    for parent in path.ancestors().skip(2).take_while(|p| p.starts_with(&out)) {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o711))?;
    }
    // The checkout (or even its home) may not be searchable by a probe UID.
    let probe = fx.tmp.path().join("acl-probe");
    fs::copy(std::env::current_exe()?, &probe)?;
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o755))?;
    for (uid, deny) in [(1001, true), (1002, false)] {
        let (_, module) = module_path!().split_once("::").context("test module")?;
        let mut cmd = Command::new(&probe);
        cmd.arg("--exact")
            .arg(format!("{module}::mapped_acl_read_probe"))
            .uid(uid)
            .gid(1002)
            .env("BACKUP_TEST_ACL_READ", &path);
        if deny {
            cmd.env("BACKUP_TEST_ACL_DENIED", "1");
        } else {
            cmd.env_remove("BACKUP_TEST_ACL_DENIED");
        }
        let result = cmd.output()?;
        assert!(
            result.status.success() && result.stdout.windows(8).any(|w| w == b"1 passed"),
            "{result:?}"
        );
    }
    println!("mapped access probes passed");
    Ok(())
}

fn mapped(path: &str, id: u64) -> Result<bool> {
    Ok(fs::read_to_string(path)?.lines().any(|line| {
        let mut ids = line
            .split_ascii_whitespace()
            .filter_map(|value| value.parse::<u64>().ok());
        let (Some(start), Some(_), Some(count)) = (ids.next(), ids.next(), ids.next()) else {
            return false;
        };
        id >= start && id - start < count
    }))
}

#[tokio::test]
async fn unsupported_acl_payload_leaves_plain_attributes_and_safe_mode() -> Result<()> {
    use crate::utils::attributes::encoding::catalog::{Item, write};
    let fx = backup(1)?;
    fx.put("file", b"contents")?;
    fx.run().await?;
    let conn = db(&fx)?;
    let mut acl = named_acl(6);
    *acl.first_mut().context("ACL version byte")? = 3;
    let value = b"kept plain value";
    let data = write(&[
        Item {
            kind: 1,
            name: b"user.test",
            size: value.len() as u64,
            value: Some(value),
        },
        Item {
            kind: 2,
            name: b"",
            size: acl.len() as u64,
            value: Some(&acl),
        },
    ])?;
    conn.execute(
        "INSERT INTO AttributeSets(hash, data) VALUES (?1, ?2)",
        rusqlite::params![blake3::hash(&data).as_bytes(), data],
    )?;
    conn.execute(
        "UPDATE Entries SET mode = 423, attrs_id = ?1, attrs_capture = 1, attrs_system = 1,
                            access_acl = 2, attrs_state = 1, acl_state = 1
         WHERE name = x'66696c65'",
        [conn.last_insert_rowid()],
    )?;
    fx.catalog()?.check()?;
    let out = fx.out("unsupported-acl");
    let report = fx.restore_all(&out).await?;
    assert_eq!(report.version, 1);
    assert!(report.is_complete());
    let restored = fx.restored(&out, "file");
    assert_eq!(fs::read(&restored)?, b"contents");
    assert_eq!(mode(&restored)?, 0o607);
    let mut bytes = [0; 64];
    let got = fgetxattr(File::open(restored)?, "user.test", &mut bytes)?;
    assert_eq!(bytes.get(..got), Some(value.as_slice()));
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|warning| warning.contains("access ACL"))
    );
    Ok(())
}
