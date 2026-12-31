use super::{FileBackup, fs, run};
use crate::engine::run::packs::testing::{HOOKS, Hooks};
use crate::utils::{attributes::encoding, stat::RACY_MARGIN};
use anyhow::Result;
use rusqlite::Connection;
use rustix::fs::{XattrFlags, fremovexattr, fsetxattr};
use std::{
    fs::File,
    os::unix::{ffi::OsStrExt as _, fs::PermissionsExt as _},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn private_backup() -> Result<FileBackup> {
    let backup = FileBackup::new()?;
    fs::set_permissions(&backup.src, fs::Permissions::from_mode(0o775))?;
    if let Some(parent) = backup.configured_file.parent() {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    Ok(backup)
}

fn at_the_path_limit(
    root: &std::path::Path,
) -> rustix::io::Result<(std::path::PathBuf, rustix::fd::OwnedFd, rustix::fd::OwnedFd)> {
    use crate::db::sqlite::MAX_PATH_BYTES;
    use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut directory = openat(CWD, root, flags, Mode::empty())?;
    let mut path = root.to_path_buf();
    while let Some(remaining) = (MAX_PATH_BYTES - 4).checked_sub(path.as_os_str().len() + 2) {
        let name = "d".repeat((remaining + 1).min(255));
        mkdirat(&directory, name.as_str(), Mode::RWXU)?;
        directory = openat(&directory, name.as_str(), flags, Mode::empty())?;
        path.push(name);
    }
    let file_flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY;
    let sibling = openat(&directory, "a", file_flags, Mode::RUSR | Mode::WUSR)?;
    openat(&directory, "b", file_flags, Mode::RUSR | Mode::WUSR)?;
    let long = "outside-the-catalog";
    assert!(path.join(long).as_os_str().len() > MAX_PATH_BYTES);
    mkdirat(&directory, long, Mode::RWXU)?;
    Ok((path, directory, sibling))
}

/// A POSIX ACL in which this user has an entry of their own.
fn acl_with_an_entry_for_this_user(owner: u16) -> Vec<u8> {
    let mut value = 2_u32.to_le_bytes().to_vec();
    for (tag, mode, id) in [
        (1_u16, owner, u32::MAX),
        (2, 4, rustix::process::geteuid().as_raw()),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        value.extend(tag.to_le_bytes());
        value.extend(mode.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

#[tokio::test]
async fn a_real_path_limit_report_preserves_the_directory_and_sibling_acls() -> Result<()> {
    use crate::{
        db::sqlite::PATH_LIMIT_REPORT,
        engine::restore::{RestoreOptions, restore, select},
        utils::attributes::restore::{Acl, POSIX, Slot, acl_matches, write_acl},
    };
    use anyhow::Context as _;
    use rustix::{
        fs::{AtFlags, CWD, Mode, OFlags, openat, unlinkat},
        io::Errno,
    };
    use std::os::fd::AsFd as _;

    let backup = FileBackup::new()?;
    let (path, directory, sibling) = match at_the_path_limit(&backup.src) {
        Ok(found) => found,
        Err(err @ (Errno::NAMETOOLONG | Errno::LOOP | Errno::MFILE | Errno::NFILE)) => {
            eprintln!(
                "Skipping deep scan: the system refused the descriptor-relative tree ({err})"
            );
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let posix = |value| Acl {
        kind: encoding::POSIX_ACCESS,
        value,
    };
    let (seven, six) = (
        acl_with_an_entry_for_this_user(7),
        acl_with_an_entry_for_this_user(6),
    );
    let check_acls = POSIX
        && write_acl(directory.as_fd(), posix(&seven))
        && write_acl(sibling.as_fd(), posix(&six));
    if !check_acls {
        eprintln!("Skipping ACL assertions: the system refused the POSIX ACL fixture");
    }

    let first = backup.run().await?;
    unlinkat(&directory, "b", AtFlags::empty())?;
    let next = backup.run().await?;
    let catalog = backup.catalog()?;
    let roots = catalog.unread_roots(next.version)?;
    assert!(
        matches!(roots.as_slice(), [root] if root.path == path && root.subtree
        && root.reason_code == PATH_LIMIT_REPORT && !root.covers(&path.join("a")))
    );
    assert_eq!(next.history.context("missing history")?.files_carried, 0);
    assert!(
        backup
            .restored_paths(first.version)?
            .contains(&path.join("b"))
    );
    assert!(
        !backup
            .restored_paths(next.version)?
            .contains(&path.join("b"))
    );
    let status = catalog.status()?.unreadable;
    assert!(status.other.is_empty());
    assert_eq!(status.path_limits.len(), 1);

    let out = backup.tmp.path().join("restore-deep");
    let selection = select(&backup.cfg, "t", Some(path.as_os_str()), Some(next.version))?
        .context("missing selection")?;
    let report = restore(
        selection,
        &backup.mnemonic,
        &RestoreOptions {
            into: out.clone(),
            temp_dir: None,
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.is_complete(), "{report:?}");
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut restored = openat(
        CWD,
        out.join(backup.src.strip_prefix("/")?),
        flags,
        Mode::empty(),
    )?;
    for component in path.strip_prefix(&backup.src)? {
        restored = openat(&restored, component, flags, Mode::empty())?;
    }
    let restored_sibling = openat(&restored, "a", OFlags::RDONLY, Mode::empty())?;
    if check_acls {
        assert!(acl_matches(
            restored.as_fd(),
            Slot::Access,
            Some(posix(&seven))
        ));
        assert!(acl_matches(
            restored_sibling.as_fd(),
            Slot::Access,
            Some(posix(&six))
        ));
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn missing_attribute_observations_are_refreshed_without_reading_content() -> Result<()> {
    let backup = private_backup()?;
    let path = backup.src.join("a.txt");
    let name = b"user.nonutf8-\xff";
    let file = File::open(&path)?;
    fsetxattr(&file, &name[..], b"first", XattrFlags::empty())?;
    fsetxattr(
        File::open(&backup.src)?,
        "user.directory",
        b"directory",
        XattrFlags::empty(),
    )?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let initial = backup.run().await?;
    let db_path = backup.cfg.join("t.db");
    let db = Connection::open(&db_path)?;
    db.execute_batch(
        "UPDATE Entries SET attrs_id = NULL, attrs_capture = 0, attrs_state = 4, acl_state = 4, attrs_system = NULL,
            access_acl = 0, default_acl = 0, attrs_missing = 0;
         UPDATE StatCache SET attrs_seen = 0;
         DELETE FROM AttributeSets;",
    )?;
    let opens = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        attribute_open: Some(Arc::new({
            let opens = opens.clone();
            move |_| {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    let refreshed = HOOKS.scope(hooks.clone(), backup.run()).await?;
    assert_eq!(opens.load(Ordering::Relaxed), 2);
    assert_eq!((refreshed.read_files, refreshed.stored_packs), (0, 0));
    let rows = db
        .prepare(
            "SELECT kind, attrs_capture, first_version, attrs_seen
         FROM Entries LEFT JOIN StatCache USING (entry_id) WHERE is_active = 1
         ORDER BY kind, name",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(
        rows,
        [
            ("dir".to_owned(), 1, refreshed.version, None),
            ("file".to_owned(), 1, refreshed.version, Some(true)),
            ("file".to_owned(), 1, refreshed.version, Some(true)),
        ]
    );
    let states = db
        .prepare(
            "SELECT first_version, attrs_state, acl_state FROM Entries
         WHERE name = x'612e747874' ORDER BY first_version",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(states, [(initial.version, 4, 4), (refreshed.version, 1, 0)]);
    let sets = || -> Result<i64> {
        Ok(db.query_row("SELECT count(*) FROM AttributeSets", [], |row| row.get(0))?)
    };
    assert_eq!(sets()?, 2);
    assert_eq!(HOOKS.scope(hooks, backup.run()).await?.read_files, 0);
    assert_eq!(opens.load(Ordering::Relaxed), 2);
    assert_eq!(sets()?, 2);

    fsetxattr(&file, &name[..], b"second", XattrFlags::empty())?;
    let changed = backup.run().await?;
    assert_eq!(
        (changed.read_files, changed.stored_packs, sets()?),
        (1, 0, 3)
    );
    let history = db.prepare(
        "SELECT first_version, last_version, data FROM Entries JOIN AttributeSets ON set_id = attrs_id
         LEFT JOIN Ends USING (entry_id)
         WHERE name = x'612e747874' ORDER BY first_version",
    )?.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?, row.get::<_, Vec<u8>>(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [first, second] = history.as_slice() else {
        anyhow::bail!("expected two attribute histories");
    };
    assert_eq!(
        (first.0, first.1, second.0, second.1),
        (
            refreshed.version,
            Some(changed.version - 1),
            changed.version,
            None
        )
    );
    assert!(first.2.ends_with(b"first") && second.2.ends_with(b"second"));
    assert_eq!(
        encoding::catalog::observed(&encoding::catalog::read(&second.2)?),
        (None, false)
    );
    backup.catalog()?.check()?;
    Ok(())
}

#[tokio::test]
async fn ignored_names_are_silent_and_missing_values_name_files_under_each_parent() -> Result<()> {
    let backup = private_backup()?;
    let left = backup.src.join("left");
    let right = backup.src.join("right");
    fs::create_dir(&left)?;
    fs::create_dir(&right)?;
    for i in 0..6 {
        let parent = if i % 2 == 0 { &left } else { &right };
        let mut filename = format!("file-{}-{i}-", "x".repeat(239)).into_bytes();
        filename.push(255);
        let path = parent.join(std::ffi::OsStr::from_bytes(&filename));
        fs::write(&path, b"unchanged file content")?;
        let file = File::open(path)?;
        fsetxattr(
            &file,
            "user.overlay.test",
            b"not-for-output",
            XattrFlags::empty(),
        )?;
    }
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let seed = backup.run().await?;
    assert!(
        !seed
            .warnings
            .iter()
            .any(|line| line.contains("Extended attributes:"))
    );
    let db = Connection::open(backup.cfg.join("t.db"))?;
    db.execute("UPDATE StatCache SET attrs_seen = 0", [])?;
    let hooks = Hooks {
        attribute_open: Some(Arc::new(|path| {
            if path
                .file_name()
                .is_some_and(|name| name.as_bytes().starts_with(b"file-"))
            {
                return Err(std::io::Error::from_raw_os_error(libc::EACCES));
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    for dry_run in [true, false] {
        let mut request = backup.request(None)?;
        request.dry_run = dry_run;
        let scan = HOOKS.scope(hooks.clone(), run(request)).await?;
        assert_eq!(scan.skipped_entries, 0);
        let warnings: Vec<_> = scan
            .warnings
            .iter()
            .filter(|message| message.contains("attribute or ACL unread"))
            .collect();
        let [warning] = warnings.as_slice() else {
            anyhow::bail!("expected one aggregate warning");
        };
        assert!(warning.contains("(6)"));
        assert_eq!(warning.matches(r"\xFF").count(), 4);
        assert!(warning.contains("/left/") && warning.contains("/right/"));
        let (_, samples) = warning
            .split_once("; ")
            .ok_or_else(|| anyhow::anyhow!("missing samples"))?;
        assert_eq!(
            samples
                .split(", ")
                .collect::<std::collections::HashSet<_>>()
                .len(),
            4
        );
        assert!(
            !scan
                .warnings
                .iter()
                .any(|message| message.contains("overlay"))
        );
        assert!(!warning.contains("not-for-output"));
    }
    Ok(())
}

fn named_acl() -> Vec<u8> {
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 4, 12_345),
        (4, 4, u32::MAX),
        (16, 4, u32::MAX),
        (32, 4, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    acl
}

#[tokio::test]
async fn a_weak_content_hit_cannot_assert_a_new_acl() -> Result<()> {
    use crate::utils::stat::Unchecked;

    let backup = private_backup()?;
    let path = backup.src.join("a.txt");
    let original = File::open(&path)?;
    let acl = named_acl();
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    backup.run().await?;
    let replacement = backup.src.join("replacement");
    fs::write(&replacement, vec![b'x'; fs::read(&path)?.len()])?;
    let file = File::options().read(true).write(true).open(&replacement)?;
    fsetxattr(&file, "system.posix_acl_access", &acl, XattrFlags::empty())?;
    file.set_modified(original.metadata()?.modified()?)?;
    fs::rename(replacement, path)?;
    fsetxattr(
        File::open(&backup.src)?,
        "system.posix_acl_default",
        &acl,
        XattrFlags::empty(),
    )?;

    let db = Connection::open(backup.cfg.join("t.db"))?;
    let file_state = || -> Result<(i64, bool, bool)> {
        Ok(db.query_row(
            "SELECT access_acl, attrs_id IS NOT NULL, attrs_seen
             FROM Entries JOIN StatCache USING (entry_id)
             WHERE name = x'612e747874' AND is_active = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    };
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let history_len = || -> Result<i64> {
        Ok(db.query_row(
            "SELECT count(*) FROM Entries WHERE name = x'612e747874'",
            [],
            |row| row.get(0),
        )?)
    };
    let original_entries = history_len()?;
    for _ in 0..2 {
        let mut request = backup.request(None)?;
        request.unchecked = Unchecked::CTIME.with(Unchecked::INO);
        assert_eq!(run(request).await?.read_files, 0);
        assert_eq!(file_state()?, (3, false, false));
        assert_eq!(history_len()?, original_entries + 1);
    }
    assert_eq!(
        db.query_row(
            "SELECT default_acl FROM Entries WHERE kind='dir' AND is_active = 1",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        2
    );

    assert_eq!(backup.run().await?.read_files, 1);
    assert_eq!(file_state()?.0, 2);
    assert!(file_state()?.1);
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    backup.run().await?;
    for unchecked in [Unchecked::CTIME, Unchecked::INO] {
        let mut request = backup.request(None)?;
        request.unchecked = unchecked;
        let hooks = Hooks {
            attribute_open: Some(Arc::new(|_| Err(std::io::Error::other("unexpected open")))),
            ..Hooks::default()
        };
        let scan = HOOKS.scope(hooks, run(request)).await?;
        assert_eq!(scan.read_files, 0);
        assert_eq!(file_state()?, (2, true, true));
        assert!(
            !scan
                .warnings
                .iter()
                .any(|message| message.contains("ACL unread"))
        );
    }
    fremovexattr(&file, "system.posix_acl_access")?;
    backup.run().await?;
    assert_eq!(file_state()?.0, 1);
    assert!(!file_state()?.1);
    backup.catalog()?.check()?;
    Ok(())
}

/// Asked of the system itself: no hook of the scan can miss an opening.
#[tokio::test]
async fn an_unchanged_file_is_not_opened() -> Result<()> {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

    let backup = private_backup()?;
    let path = backup.src.join("ordinary");
    fs::write(&path, b"longer than the first line of a key file")?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    backup.run().await?;
    let watch = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
    inotify::add_watch(&watch, &path, WatchFlags::OPEN)?;
    let mut buffer = [std::mem::MaybeUninit::uninit(); 512];
    let mut opened = || inotify::Reader::new(&watch, &mut buffer).next().is_ok();
    assert_eq!(backup.run().await?.read_files, 0);
    assert!(!opened());
    drop(File::open(&path)?);
    assert!(opened());
    Ok(())
}

#[tokio::test]
async fn torn_content_retains_a_stable_attribute_look_without_cache_credit() -> Result<()> {
    use std::{os::unix::fs::FileExt, time::SystemTime};

    let backup = private_backup()?;
    let cases = [("growing", 1, false), ("growing-with-acl", 2, true)];
    for (name, _, has_acl) in cases {
        let path = backup.src.join(name);
        fs::write(&path, b"before")?;
        if has_acl {
            let file = File::open(path)?;
            fsetxattr(
                &file,
                "system.posix_acl_access",
                &named_acl(),
                XattrFlags::empty(),
            )?;
            fsetxattr(&file, "user.extra", b"kept", XattrFlags::empty())?;
        }
    }
    let stamp = SystemTime::now() - Duration::from_secs(60);
    let db = Connection::open(backup.cfg.join("t.db"))?;
    let hooks = Hooks {
        source_opened: Some(Arc::new(|path| {
            if path
                .file_name()
                .is_some_and(|name| name.as_bytes().starts_with(b"growing"))
            {
                let file = File::options().write(true).open(path)?;
                let end = file.metadata()?.len();
                file.write_all_at(if end == 6 { b"a" } else { b"b" }, 0)?;
                file.write_all_at(b"more", end)?;
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    for _ in 0..2 {
        for (name, _, _) in cases {
            let file = File::options().write(true).open(backup.src.join(name))?;
            file.set_len(6)?;
            file.set_modified(stamp)?;
        }
        HOOKS.scope(hooks.clone(), backup.run()).await?;
        for (name, access, has_acl) in cases {
            let current = db.query_row(
                "SELECT state = 1, attrs_capture, access_acl, attrs_seen, data
                 FROM Entries JOIN StatCache USING (entry_id)
                 LEFT JOIN AttributeSets ON set_id = attrs_id WHERE name = ?1",
                [name.as_bytes()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, Option<Vec<u8>>>(4)?,
                    ))
                },
            )?;
            assert_eq!(
                (current.0, current.1, current.2, current.3),
                (true, 1, access, false),
                "{name}"
            );
            let items = current
                .4
                .as_deref()
                .map(encoding::catalog::read)
                .transpose()?;
            assert_eq!(
                items.as_ref().is_some_and(|items| {
                    items
                        .iter()
                        .any(|item| item.kind == 1 && item.value == Some(b"kept"))
                }),
                has_acl
            );
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM Entries WHERE name = ?1",
                    [name.as_bytes()],
                    |r| r.get::<_, i64>(0)
                )?,
                1,
                "{name}",
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn cached_attributes_do_not_carry_an_access_acl_across_mode_or_owner_changes() -> Result<()> {
    use crate::utils::stat::Observed;

    let backup = private_backup()?;
    let path = backup.src.join("a.txt");
    let file = File::open(&path)?;
    let flags = XattrFlags::empty();
    fsetxattr(&file, "system.posix_acl_access", &named_acl(), flags)?;
    fsetxattr(&file, "user.extra", b"kept", flags)?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let initial = backup.run().await?;
    let db = Connection::open(backup.cfg.join("t.db"))?;
    let row = || -> Result<(i64, i64, bool, Vec<u8>)> {
        Ok(db.query_row(
            "SELECT access_acl, attrs_missing, attrs_seen, data
             FROM Entries JOIN StatCache USING (entry_id) JOIN AttributeSets ON set_id = attrs_id
             WHERE name = x'612e747874'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?)
    };
    assert_eq!((row()?.0, row()?.1, row()?.2), (2, 0, true));
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    // Model a same-signature hit, such as a change not visible to the cache.
    let ctime = Observed::of(&file.metadata()?).signature.ctime_ns;
    db.execute(
        "UPDATE StatCache SET ctime_ns = ?1 WHERE entry_id IN (
             SELECT entry_id FROM Entries WHERE name = x'612e747874' AND first_version = ?2)",
        (ctime, initial.version),
    )?;
    let hooks = Hooks {
        attribute_open: Some(Arc::new(|_| {
            Err(std::io::Error::other("unexpected attribute open"))
        })),
        ..Hooks::default()
    };
    let hit = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!(hit.read_files, 0);
    let (access, missing, seen, data) = row()?;
    assert_eq!((access, missing, seen), (3, 4, false));
    assert_eq!(
        encoding::catalog::observed(&encoding::catalog::read(&data)?),
        (None, false)
    );
    assert!(data.ends_with(b"kept"));
    backup.catalog()?.check()?;
    Ok(())
}

#[tokio::test]
async fn missing_attribute_entries_are_reported_even_when_the_look_is_cached() -> Result<()> {
    let backup = private_backup()?;
    // Inject a stable omission without relying on an individual filesystem's capacity.
    let omitted = Hooks {
        attribute_capture: Some(Arc::new(|path| {
            (path.file_name()? == "a.txt").then(|| {
                let mut look = encoding::test_snapshot(b"user.kept", b"kept");
                look.missing = crate::utils::attributes::LIMIT;
                look.state = crate::utils::attributes::INCOMPLETE;
                look
            })
        })),
        ..Hooks::default()
    };
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let missing = |run: &crate::engine::run::RunBackupResult| {
        run.warnings
            .iter()
            .filter(|line| line.contains("Entries with missing extended attributes or ACLs: 1"))
            .count()
    };
    let first = HOOKS.scope(omitted.clone(), backup.run()).await?;
    assert_eq!(missing(&first), 1);
    assert!(
        first
            .warnings
            .iter()
            .any(|line| line.contains("attribute limit exceeded"))
    );
    let cached = HOOKS.scope(omitted, backup.run()).await?;
    assert_eq!(cached.read_files, 0);
    assert_eq!(missing(&cached), 1);
    assert!(
        !cached
            .warnings
            .iter()
            .any(|line| line.contains("attribute limit exceeded"))
    );
    fs::write(backup.src.join("a.txt"), b"changed")?;
    assert_eq!(
        missing(&backup.run().await?),
        0,
        "ended entries are not counted"
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_attribute_open_keeps_content_and_only_current_metadata() -> Result<()> {
    use crate::utils::stat::{Observed, Unchecked};
    let backup = private_backup()?;
    let file = File::open(backup.src.join("a.txt"))?;
    fsetxattr(&file, "user.keep", b"first", XattrFlags::empty())?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let initial = backup.run().await?;
    let db = Connection::open(backup.cfg.join("t.db"))?;
    db.execute_batch(
        "UPDATE StatCache SET attrs_seen = 0;
         UPDATE Entries SET attrs_capture = 0, attrs_state = 4, acl_state = 4, attrs_system = NULL, access_acl = 0
         WHERE kind = 'file' AND name != x'612e747874' AND is_active = 1;",
    )?;
    let hooks = Hooks {
        attribute_open: Some(Arc::new(|_| {
            Err(std::io::Error::from_raw_os_error(libc::EACCES))
        })),
        ..Hooks::default()
    };
    let current = || -> Result<(i64, i64, i64, i64, bool)> {
        Ok(db.query_row(
            "SELECT first_version, attrs_capture, attrs_missing, access_acl, attrs_seen
             FROM Entries JOIN StatCache USING (entry_id)
             WHERE name = x'612e747874' AND is_active = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?)
    };
    assert_eq!(
        HOOKS.scope(hooks.clone(), backup.run()).await?.read_files,
        0
    );
    assert_eq!(current()?, (initial.version, 1, 0, 1, false));
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM Entries WHERE attrs_capture = 0 AND is_active = 1",
            [],
            |r| r.get::<_, i64>(0),
        )?,
        1
    );
    fsetxattr(&file, "user.keep", b"second", XattrFlags::empty())?;
    // Exercise a weak hit even on volumes that do not identify themselves.
    // The scanner refuses to ignore ctime on those volumes.
    let actual = Observed::of(&file.metadata()?).signature;
    db.execute(
        "UPDATE StatCache SET ctime_ns = ?1, ino = ~ino WHERE entry_id IN (
             SELECT entry_id FROM Entries WHERE name = x'612e747874' AND is_active = 1
         )",
        [actual.ctime_ns],
    )?;
    let mut request = backup.request(None)?;
    request.unchecked = Unchecked::INO;
    let changed = HOOKS.scope(hooks, run(request)).await?;
    assert_eq!((changed.read_files, changed.stored_packs), (0, 0));
    assert_eq!(current()?, (changed.version, 2, 2, 3, false));
    let states: (u8, u8, u8) = db.query_row(
        "SELECT attrs_state, acl_state, flags_state FROM Entries
         WHERE name = x'612e747874' AND is_active = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(states, (3, 3, 4));
    backup.catalog()?.check()?;
    Ok(())
}
