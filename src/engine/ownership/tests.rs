use super::*;
use crate::engine::lock::CatalogLock;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn external_scratch_checks_the_base_and_its_ancestors() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let nested = cfg.join("a/b");
    fs::create_dir_all(&nested)?;
    let alias = tmp.path().join("alias");
    symlink(&cfg, &alias)?;
    for inside in [&alias, &alias.join("a/b")] {
        assert!(ReaderBase::external(&cfg, inside.clone()).is_err());
    }
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside)?;
    let base = ReaderBase::external(&cfg, outside.clone())?;
    // Retarget the spelling. Creation must still use the held parent;
    // the subsequent pathname probe cannot find that child and cleans up.
    fs::rename(&outside, tmp.path().join("moved"))?;
    symlink(&cfg, &outside)?;
    assert!(base.scratch().is_err());
    assert_eq!(fs::read_dir(&cfg)?.count(), 1);
    Ok(())
}

#[test]
fn writer_requires_own_directory_and_any_existing_catalog() {
    let dir = Entry {
        uid: 1000,
        kind: FileType::Directory,
        mode: Mode::from_raw_mode(0o755),
    };
    let file = Entry {
        kind: FileType::RegularFile,
        mode: Mode::from_raw_mode(0o660),
        ..dir
    };
    let owner = account(1000);
    let foreign = format!(
        "Cannot write this backup: its configuration directory belongs to {owner}. Run this command as {owner} only if any existing catalog also belongs to that user:\n/a\\x0Ab"
    );
    let root = format!(
        "{foreign}\nTo back up files only root can read, create a separate backup in root's default configuration directory with its own destination."
    );
    let mixed = |file, dir| {
        format!(
            "Cannot write this backup: the catalog belongs to {}, but the configuration directory belongs to {}. Both must belong to the user running this command. Stop backup commands and have the administrator check which account should own both before changing ownership. Catalog:\n/a\\x0Ab/t.db",
            account(file),
            account(dir)
        )
    };
    let shared = "Cannot write this backup: the configuration directory allows group or other users to write. Remove group and other write permission from this directory, then retry:\n/a\\x0Ab";
    let directory = "Cannot write this backup: the configuration path is not a directory or is a symbolic link. Specify the directory itself:\n/a\\x0Ab";
    let catalog = "Cannot write this backup: the catalog is not a regular file or is a symbolic link. Check this entry before retrying; backup will not follow or replace it:\n/a\\x0Ab/t.db";
    let cases = [
        (1000, dir, None, Ok(())),
        (1000, dir, Some(file), Ok(())),
        (0, dir, None, Err(root)),
        (2000, dir, Some(file), Err(foreign)),
        (0, Entry { uid: 0, ..dir }, Some(file), Err(mixed(1000, 0))),
        (
            1000,
            dir,
            Some(Entry { uid: 2000, ..file }),
            Err(mixed(2000, 1000)),
        ),
        (
            1000,
            Entry {
                kind: FileType::Symlink,
                ..dir
            },
            None,
            Err(directory.to_owned()),
        ),
        (1000, file, None, Err(directory.to_owned())),
        (1000, dir, Some(dir), Err(catalog.to_owned())),
        (
            1000,
            dir,
            Some(Entry {
                kind: FileType::Symlink,
                ..file
            }),
            Err(catalog.to_owned()),
        ),
        (
            1000,
            Entry {
                mode: dir.mode | Mode::WGRP,
                ..dir
            },
            None,
            Err(shared.to_owned()),
        ),
        (
            1000,
            Entry {
                mode: dir.mode | Mode::WOTH,
                ..dir
            },
            None,
            Err(shared.to_owned()),
        ),
    ];
    for (uid, directory, catalog, expected) in cases {
        assert_eq!(
            allow(uid, directory, catalog).map_err(|e| e.at(Path::new("/a\nb"), "t").to_string()),
            expected
        );
    }
}

#[test]
fn shared_config_and_links_are_refused_before_creating_the_lock() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("config");
    fs::create_dir(&cfg)?;
    let refused = |directory: &Path| -> Result<()> {
        let err = CatalogLock::try_acquire(directory, "t")
            .err()
            .context("locked")?;
        assert!(err.is::<Refused>(), "{err:#}");
        assert!(!cfg.join("t.lock").try_exists()?);
        Ok(())
    };
    for mode in [0o720, 0o702] {
        fs::set_permissions(&cfg, fs::Permissions::from_mode(mode))?;
        refused(&cfg)?;
    }
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700))?;
    let link = tmp.path().join("link");
    symlink(&cfg, &link)?;
    refused(&link.join(""))?;
    fs::write(cfg.join("real"), "")?;
    symlink("real", cfg.join("t.db"))?;
    refused(&cfg)
}

#[test]
fn no_pid_is_written_through_a_link() -> Result<()> {
    let tmp = crate::engine::testing::temp_config()?;
    let other = tmp.path().join("other");
    fs::write(&other, b"keep")?;
    let lock = tmp.path().join("t.lock");
    for link in [false, true] {
        if link {
            symlink(&other, &lock)?;
        } else {
            fs::hard_link(&other, &lock)?;
        }
        let result = CatalogLock::try_acquire(tmp.path(), "t");
        assert_eq!(fs::read(&other)?, b"keep");
        assert!(result.is_err());
        fs::remove_file(&lock)?;
    }
    Ok(())
}

#[test]
fn foreign_leftovers_are_named_separately_and_left_alone() -> Result<()> {
    use rustix::fs::{Uid, chown};
    use std::os::unix::fs::MetadataExt;

    if !geteuid().is_root() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("a *\nb");
    fs::create_dir(&cfg)?;
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700))?;
    fs::write(cfg.join("t.db"), "")?;
    for name in [
        ".format1-publication-t.db",
        "t.images",
        "t.writer",
        "t.lock",
        ".t.tmp.writer",
        "t.images/names.db",
        ".format1-publication-t.db/stage-123456",
    ] {
        let path = cfg.join(name);
        if let Some((parent, _)) = name.split_once('/') {
            fs::create_dir(cfg.join(parent))?;
        }
        if name.starts_with(".format1-publication-") || name == "t.images" {
            fs::create_dir(&path)?;
        } else {
            fs::write(&path, "cache")?;
        }
        chown(&path, Some(Uid::from_raw(65534)), None)?;
        let err = CatalogLock::try_acquire(&cfg, "t")
            .err()
            .context("took over")?;
        let message = err.to_string();
        let (advice, shown) = message.split_once('\n').context("no separate path")?;
        assert!(
            advice.contains("uid 65534")
                && advice.contains("root")
                && advice.contains("chown")
                && !advice.contains("a *"),
            "{advice}"
        );
        assert_eq!(
            shown,
            format!("{}/a *\\x0Ab/{name}", escaped_path(tmp.path()))
        );
        assert_eq!(path.metadata()?.uid(), 65534);
        fs::rename(&path, cfg.join(format!("{name}.old")))?;
    }
    Ok(())
}

async fn denied_as_reader(cfg: &Path) -> Result<()> {
    use crate::storage::{BlobStore, ObjectKey, local::LocalStore, spool::Spooled};
    let check = |err: anyhow::Error, path: &Path| {
        let message = format!("{err:#}");
        assert!(message.ends_with(&format!(
                "This belongs to another user, {}. Stop backup commands and ask root to give it back to {} with chown after checking the path and its contents:\n{}",
                account(0), account(65534), escaped_path(path)
            )), "{message}");
    };
    check(
        CatalogLock::try_acquire_existing(cfg, "t")
            .err()
            .context("took the lock")?,
        &cfg.join("t.lock"),
    );
    let denied_lock = |name: &str| {
        crate::engine::lock::reader_lock(&cfg.join(format!("{name}.db")), false)
            .err()
            .context("opened private reader lock")
    };
    check(denied_lock("t")?, &cfg.join("t.read"));
    let message = denied_lock("other")?.to_string();
    assert!(message.starts_with("Cannot open reader lock: ") && message.ends_with(&format!(
            ". This belongs to {}. Run this command as the backup's owner, {}, or check access:\n{}",
            account(0), account(1001), escaped_path(&cfg.join("other.read"))
        )) && !message.contains("chown"), "{message}");
    let disk = cfg.join("disk");
    let store = LocalStore::new(&disk).for_owner(catalog_uid(cfg, "t")?);
    let marker = ObjectKey::Format1Marker;
    let object = store.object_path(&marker);
    let reader = LocalStore::new(&disk).for_owner(catalog_uid(cfg, "other")?);
    let denied = reader
        .get_whole(&marker, 1)
        .await
        .err()
        .context("read private marker")?;
    assert_eq!(
        denied.to_string(),
        format!(
            "cannot open: {}. This belongs to {}. Run this command as the backup's owner, {}, or check access:\n{}",
            Errno::ACCESS,
            account(0),
            account(1001),
            escaped_path(&object)
        )
    );
    check(
        store
            .get_whole(&marker, 1)
            .await
            .err()
            .context("read marker")?,
        &object,
    );
    check(
        store
            .create_spooled(&marker, &Spooled::of(vec![1]))
            .await
            .err()
            .context("confirmed marker")?,
        &object,
    );
    check(
        store
            .create_bytes(
                &ObjectKey::Format1Head(
                    crate::format1::object_name::HeadName::new(
                        crate::format1::tree::Term::new(1)?,
                        &crate::format1::tree::TermSalt::parse(&[7; 32])?,
                        crate::format1::tree::Generation::new(1)?,
                    )
                    .into(),
                ),
                b"head",
            )
            .await
            .err()
            .context("wrote head")?,
        &disk,
    );
    Ok(())
}

#[test]
fn shared_parents_are_not_backup_leftovers() -> Result<()> {
    use crate::storage::{Namespace, local::LocalStore};

    const CHILD: &str = "BACKUP_TEST_SHARED_PARENT";
    const OWNER: u32 = 1000;
    let namespace = Namespace::format1(&crate::format1::sign::BackupId::parse(&[7; 32])?);
    if let Some(dir) = std::env::var_os(CHILD) {
        let shared = Path::new(&dir).join("share\nd");
        let disk = shared.join("disk");
        // With the shared directory itself as the destination it opens for
        // reading, but looking up the namespace in it still needs search.
        for (base, action, target) in [
            (&disk, "open the destination", disk.clone()),
            (&shared, "open", shared.join(namespace.as_str())),
        ] {
            let denied = LocalStore::at(base, &namespace)
                .for_owner(OWNER)
                .pinned()
                .err()
                .context("opened through a directory without search permission")?;
            assert_eq!(
                denied.to_string(),
                format!(
                    "cannot {action}: {}. Check access:\n{}",
                    Errno::ACCESS,
                    escaped_path(&target)
                )
            );
        }
        return Ok(());
    }
    if !geteuid().is_root() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
    let shared = tmp.path().join("share\nd");
    let disk = shared.join("disk");
    let owner = Some(rustix::fs::Uid::from_raw(OWNER));
    for base in [&shared, &disk] {
        let root = base.join(namespace.as_str());
        fs::create_dir_all(&root)?;
        rustix::fs::chown(root, owner, None)?;
    }
    rustix::fs::chown(disk, owner, None)?;
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o744))?;
    run_as(OWNER, CHILD, tmp.path())
}

pub(crate) fn run_as(uid: u32, variable: &str, directory: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let local = directory.join("test-owner");
    let executable = std::env::current_exe()?;
    if fs::hard_link(&executable, &local).is_err() {
        fs::copy(&executable, &local)?;
    }
    let result = std::process::Command::new(local)
        .args([
            "--exact",
            std::thread::current().name().context("test name")?,
        ])
        .uid(uid)
        .gid(uid)
        .env(variable, directory)
        .output()?;
    anyhow::ensure!(
        result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
        "{result:?}"
    );
    Ok(())
}

#[test]
fn foreign_writer_is_told_when_the_two_owners_differ() -> Result<()> {
    if !geteuid().is_root() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path();
    rustix::fs::chown(cfg, Some(rustix::fs::Uid::from_raw(65534)), None)?;
    fs::write(cfg.join("other.db"), "")?;
    let mixed = writer(cfg, "other")
        .err()
        .context("admitted mixed owners")?;
    let message = mixed.to_string();
    assert!(
        message.contains(&format!(
            "the catalog belongs to {}, but the configuration directory belongs to {}. Both must belong to the user running this command.",
            account(0), account(65534)
        )) && !message.contains("Run this command as"),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn denied_root_leftovers_name_the_entry_for_the_owner() -> Result<()> {
    use crate::storage::{ObjectKey, local::LocalStore};
    const CHILD: &str = "BACKUP_TEST_DENIED_ROOT";
    if let Some(dir) = std::env::var_os(CHILD) {
        return denied_as_reader(&Path::new(&dir).join("owner\nconfig")).await;
    }
    if !geteuid().is_root() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
    let cfg = tmp.path().join("owner\nconfig");
    fs::create_dir(&cfg)?;
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700))?;
    let owner = Some(rustix::fs::Uid::from_raw(65534));
    rustix::fs::chown(&cfg, owner, None)?;
    fs::write(cfg.join("t.db"), "")?;
    rustix::fs::chown(cfg.join("t.db"), owner, None)?;
    fs::write(cfg.join("other.db"), "")?;
    rustix::fs::chown(
        cfg.join("other.db"),
        Some(rustix::fs::Uid::from_raw(1001)),
        None,
    )?;
    fs::write(cfg.join("t.lock"), "123")?;
    fs::set_permissions(cfg.join("t.lock"), fs::Permissions::from_mode(0o600))?;
    let lock = cfg.join("t.read");
    fs::write(&lock, "")?;
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    fs::hard_link(&lock, cfg.join("other.read"))?;
    let held = crate::engine::lock::reader_lock(&cfg.join("t.db"), false)?;
    let disk = cfg.join("disk");
    fs::create_dir(&disk)?;
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o755))?;
    let object = LocalStore::new(&disk).object_path(&ObjectKey::Format1Marker);
    fs::write(&object, [1])?;
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600))?;
    run_as(65534, CHILD, tmp.path())?;
    let inode = fstat(&held)?.st_ino;
    assert_eq!(
        (
            rustix::fs::lstat(lock)?.st_ino,
            rustix::fs::lstat(cfg.join("other.read"))?.st_ino
        ),
        (inode, inode)
    );
    Ok(())
}
