//! Native flag round trips and the boundaries where a restore may set them.

use super::{again::stopped, *};
use crate::utils::file_flags::{self, System};
use rustix::{fd::AsFd as _, io::Errno};
use std::os::unix::fs::PermissionsExt as _;

const NODUMP: u64 = if cfg!(target_os = "linux") { 0x40 } else { 1 };
const IMMUTABLE: u64 = if cfg!(target_os = "linux") { 0x10 } else { 2 };

fn held(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    Ok(File::from(rustix::fs::open(path, flags, Mode::empty())?))
}

fn flags(path: &Path) -> Result<u64> {
    Ok(file_flags::read(held(path)?.as_fd())?)
}

fn set(path: &Path, bit: u64, on: bool) -> Result<()> {
    let handle = held(path)?;
    let before = file_flags::read(handle.as_fd())?;
    let now = if on { before | bit } else { before & !bit };
    if before != now {
        file_flags::write(handle.as_fd(), now)?;
    }
    anyhow::ensure!(file_flags::read(handle.as_fd())? & bit == if on { bit } else { 0 });
    Ok(())
}

fn supports_nodump(path: &Path) -> Result<bool> {
    match set(path, NODUMP, true) {
        Err(err)
            if err
                .downcast_ref::<Errno>()
                .is_some_and(|&err| file_flags::unsupported(err)) =>
        {
            eprintln!("No nodump support on the test filesystem.");
            Ok(false)
        }
        result => result.map(|()| true),
    }
}

fn change_time(path: &Path) -> Result<(i64, i64)> {
    let stat = fs::metadata(path)?;
    Ok((stat.ctime(), stat.ctime_nsec()))
}

pub(super) async fn assert_directory_unchanged(
    path: &Path,
    mut restore: impl AsyncFnMut() -> Result<()>,
) -> Result<()> {
    // UFS soft updates can touch the parent after removing a staging directory.
    for _ in 0..5 {
        let before = change_time(path)?;
        restore().await?;
        if change_time(path)? == before {
            return Ok(());
        }
    }
    anyhow::bail!("directory change time moved on every restore");
}

/// Cover each name before a restore can make it immutable, including on
/// panic or an early return. All paths belong to this test's private tree.
struct ClearFlag(u64, Vec<PathBuf>);

impl Drop for ClearFlag {
    fn drop(&mut self) {
        for path in &self.1 {
            if let Err(err) = set(path, self.0, false)
                && err.downcast_ref::<Errno>() != Some(&Errno::NOENT)
            {
                eprintln!(
                    "Cannot clear the test flag on {}: {err:#}",
                    escaped_path(path)
                );
            }
        }
    }
}

fn record_flags(fx: &Fixture, kind: &str, bits: u64) -> Result<()> {
    let conn = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    conn.execute(
        "UPDATE Entries SET flags = ?1, flags_state = 1 WHERE kind = ?2",
        rusqlite::params![i64::try_from(bits)?, kind],
    )?;
    Ok(())
}

async fn linked_nodump_source() -> Result<Option<Fixture>> {
    let fx = backup(1)?;
    fx.put("d/a", b"same inode")?;
    let [dir, a, b] = ["d", "d/a", "d/b"].map(|name| fx.src.join(name));
    fs::hard_link(&a, b)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    if !supports_nodump(&a)? {
        return Ok(None);
    }
    set(&dir, NODUMP, true)?;
    fx.run().await?;
    Ok(Some(fx))
}

#[tokio::test]
async fn a_flagged_hard_link_set_resumes_from_its_first_name() -> Result<()> {
    let Some(fx) = linked_nodump_source().await? else {
        return Ok(());
    };
    let interrupted = fx.out("before-last-name");
    stopped(&fx, &interrupted, stop::Point::Placed(0)).await?;
    let first = fx.restored(&interrupted, "d/a");
    assert_eq!(flags(&first)? & NODUMP, 0, "flag before the last link");
    assert!(!fx.restored(&interrupted, "d/b").exists());
    assert_eq!(flags(&fx.restored(&interrupted, "d"))? & NODUMP, 0);
    let inode = fs::metadata(&first)?.ino();
    let resumed = fx.restore_all(&interrupted).await?;
    assert!(resumed.is_complete(), "{resumed:#?}");
    assert_eq!((resumed.already, resumed.linked, resumed.bytes), (1, 1, 0));
    assert_eq!(fs::metadata(&first)?.ino(), inode);
    assert_eq!(fs::metadata(fx.restored(&interrupted, "d/b"))?.ino(), inode);
    assert_eq!(flags(&first)? & NODUMP, 0);
    assert!(
        resumed
            .metadata_warnings
            .iter()
            .any(|note| note.contains("nodump file flag is on record and missing")),
        "{resumed:#?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
async fn capability_link_source(recorded: Option<&[u8]>) -> Result<Option<Fixture>> {
    use crate::utils::attributes::{
        CAPABILITY_NAME,
        encoding::{PROTECTED, catalog},
        test_set_native,
    };
    if !in_root_user_namespace()? {
        eprintln!("Skipped native capability hard links: requires root in a user namespace.");
        return Ok(None);
    }
    let fx = backup(1)?;
    let probe = File::create(fx.out("capability-probe"))?;
    let cap = super::super::metadata::test_capability_value();
    match test_set_native(probe.as_fd(), CAPABILITY_NAME, &cap) {
        Ok(()) => (),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            eprintln!(
                "Skipped native capability hard links: the test filesystem refused the attribute."
            );
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    }
    fx.put("d/a", b"same capable inode")?;
    fs::hard_link(fx.src.join("d/a"), fx.src.join("d/b"))?;
    fx.run().await?;
    if let Some(value) = recorded {
        // Capture in a user namespace cannot prove the capability's UID binding.
        let bytes = catalog::write(&[catalog::Item {
            kind: PROTECTED,
            name: CAPABILITY_NAME,
            size: value.len() as u64,
            value: Some(value),
        }])?;
        let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
        db.execute(
            "INSERT INTO AttributeSets(hash, data) VALUES (?1, ?2)",
            rusqlite::params![blake3::hash(&bytes).as_bytes(), bytes],
        )?;
        db.execute(
            "UPDATE Entries SET attrs_id = ?1, attrs_capture = 1, attrs_system = 1, attrs_state = 1
             WHERE kind = 'file'",
            [db.last_insert_rowid()],
        )?;
    }
    Ok(Some(fx))
}

#[cfg(target_os = "linux")]
fn assert_capability(path: &Path, value: &[u8]) -> Result<()> {
    let file = File::open(path)?;
    let mut actual = [0; 32];
    let size = rustix::fs::fgetxattr(
        &file,
        crate::utils::attributes::CAPABILITY_NAME,
        &mut actual,
    )?;
    assert_eq!(actual.get(..size), Some(value));
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_hard_link_with_its_recorded_capability_supplies_a_missing_name() -> Result<()> {
    let cap = super::super::metadata::test_capability_value();
    let Some(fx) = capability_link_source(Some(&cap)).await? else {
        return Ok(());
    };
    let out = fx.out("capability-links");
    stopped(&fx, &out, stop::Point::Placed(0)).await?;
    let [a, b] = ["d/a", "d/b"].map(|name| fx.restored(&out, name));
    assert_capability(&a, &cap)?;
    let inode = fs::metadata(&a)?.ino();
    for attempt in 0..2 {
        if attempt == 1 {
            fs::remove_file(&b)?;
        }
        assert!(!b.exists());
        let resumed = fx.restore_all(&out).await?;
        assert!(resumed.is_complete(), "{resumed:#?}");
        assert_eq!(
            (
                resumed.already,
                resumed.linked,
                resumed.apart,
                resumed.bytes
            ),
            (1, 1, 0, 0)
        );
        assert_eq!(fs::metadata(&a)?.ino(), inode);
        assert_eq!(fs::metadata(&b)?.ino(), inode);
        assert_capability(&b, &cap)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn different_and_unrecorded_capabilities_keep_hard_link_names_apart() -> Result<()> {
    use crate::utils::attributes::{CAPABILITY_NAME, test_set_native};
    let cap = super::super::metadata::test_capability_value();
    let mut other = cap;
    other[0] ^= 1;
    for recorded in [Some(cap.as_slice()), None] {
        let Some(fx) = capability_link_source(recorded).await? else {
            return Ok(());
        };
        let out = fx.out("apart-capability-links");
        stopped(&fx, &out, stop::Point::Placed(0)).await?;
        let [a, b] = ["d/a", "d/b"].map(|name| fx.restored(&out, name));
        test_set_native(File::open(&a)?.as_fd(), CAPABILITY_NAME, &other)?;
        let before = change_time(&a)?;
        for already in [1, 2] {
            let report = fx.restore_all(&out).await?;
            assert!(report.is_complete(), "{report:#?}");
            assert_eq!(
                (report.already, report.linked, report.apart),
                (already, 0, 1)
            );
            assert!(
                report
                    .metadata_warnings
                    .iter()
                    .any(|warning| { warning.contains("file capability were kept apart") }),
                "{report:#?}"
            );
            assert_ne!(fs::metadata(&a)?.ino(), fs::metadata(&b)?.ino());
            assert_eq!(change_time(&a)?, before);
            assert_capability(&a, &other)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_restores_the_metadata_of_links_in_a_tree() -> Result<()> {
    use rustix::fs::{AtFlags, CWD, Mode, chmodat};
    use std::os::unix::fs::symlink;

    let fx = backup(1)?;
    let targets = fx.out("link-targets");
    fs::create_dir_all(targets.join("dir"))?;
    fs::write(targets.join("file"), b"target contents")?;
    fs::create_dir(fx.src.join("links"))?;
    let saved_stat = |path: &Path| -> Result<_> {
        let stat = fs::symlink_metadata(path)?;
        Ok((
            stat.uid(),
            stat.gid(),
            stat.mode(),
            stat.mtime(),
            stat.mtime_nsec(),
        ))
    };
    let [file, missing, dir] = ["file", "missing", "dir"].map(|name| targets.join(name));
    let target_stat = |path: &Path| -> Result<_> { Ok((saved_stat(path)?, change_time(path)?)) };
    let before = [target_stat(&file)?, target_stat(&dir)?];
    let links = ["links/file", "links/dangling", "links/dir"];
    for (name, target) in links.into_iter().zip([&file, &missing, &dir]) {
        let source = fx.src.join(name);
        symlink(target, &source)?;
        chmodat(
            CWD,
            &source,
            Mode::from_bits_truncate(0o751),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        date(&source, 1_600_000_000, 5)?;
        assert_eq!(saved_stat(&source)?.2 & 0o777, 0o751);
    }
    fx.run().await?;
    let out = fx.out("macos-links");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    for (name, target) in links.into_iter().zip([&file, &missing, &dir]) {
        let restored = fx.restored(&out, name);
        assert_eq!(fs::read_link(&restored)?, *target);
        assert_eq!(saved_stat(&restored)?, saved_stat(&fx.src.join(name))?);
    }
    assert_eq!([target_stat(&file)?, target_stat(&dir)?], before);
    assert_eq!(fs::read(file)?, b"target contents");
    assert_eq!(fs::read_dir(dir)?.count(), 0);
    assert!(!missing.exists());
    Ok(())
}

#[tokio::test]
async fn a_flagged_directory_settles_on_the_next_run() -> Result<()> {
    let Some(fx) = linked_nodump_source().await? else {
        return Ok(());
    };
    let before_directories = fx.out("before-settlement");
    stopped(&fx, &before_directories, stop::Point::Settle).await?;
    assert_eq!(
        flags(&fx.restored(&before_directories, "d/a"))? & NODUMP,
        NODUMP
    );
    let pending = fx.restored(&before_directories, "d");
    assert_eq!(flags(&pending)? & NODUMP, 0);
    assert_eq!(fs::metadata(&pending)?.mode() & 0o777, 0o700);
    let resumed = fx.restore_all(&before_directories).await?;
    assert!(
        resumed.is_complete() && resumed.metadata_warnings.is_empty(),
        "{resumed:#?}"
    );
    assert_eq!((resumed.already, resumed.bytes), (2, 0));
    assert_eq!(fs::metadata(&pending)?.mode() & 0o777, 0o755);
    assert_eq!(
        fs::metadata(&pending)?.modified()?,
        fs::metadata(fx.src.join("d"))?.modified()?
    );
    assert_eq!(flags(&pending)? & NODUMP, NODUMP);

    let [dir, a, b] = ["d", "d/a", "d/b"].map(|name| fx.restored(&before_directories, name));
    assert_eq!(fs::metadata(&a)?.ino(), fs::metadata(&b)?.ino());
    for path in [&dir, &a, &b] {
        assert_eq!(flags(path)? & NODUMP, NODUMP);
    }
    let before = change_time(&a)?;
    assert_directory_unchanged(&dir, async || {
        let repeat = fx.restore_all(&before_directories).await?;
        assert!(
            repeat.is_complete() && repeat.metadata_warnings.is_empty(),
            "{repeat:#?}"
        );
        assert_eq!(repeat.already, 2);
        assert_eq!(change_time(&a)?, before);
        Ok(())
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn different_file_flags_leave_the_users_inode_untouched() -> Result<()> {
    let fx = backup(1)?;
    fx.put("d/file", b"kept bytes")?;
    if !supports_nodump(&fx.src.join("d/file"))? {
        return Ok(());
    }
    fx.run().await?;
    let out = fx.out("local");
    let initial = fx.restore_all(&out).await?;
    assert!(initial.is_complete(), "{initial:#?}");
    let file = fx.restored(&out, "d/file");
    set(&file, NODUMP, false)?;
    let inode = fs::metadata(&file)?.ino();
    let before = change_time(&file)?;
    let report = fx.restore_all(&out).await?;
    assert_eq!(
        flags(&file)? & NODUMP,
        0,
        "restore wrote to an existing inode"
    );
    assert_eq!(change_time(&file)?, before);
    assert_eq!(fs::metadata(&file)?.ino(), inode);
    assert_eq!(fs::read(file)?, b"kept bytes");
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!((report.already, report.bytes), (1, 0));
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|warning| warning.contains("nodump file flag is on record and missing"))
    );
    Ok(())
}

#[tokio::test]
async fn missing_root_flags_are_not_a_difference_on_either_run() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backup(1)?;
    fx.put("d/a", b"same file")?;
    fs::hard_link(fx.src.join("d/a"), fx.src.join("d/b"))?;
    fx.run().await?;
    let (bit, notice) = if System::NATIVE == System::Linux {
        (IMMUTABLE, "the immutable file flag needs root")
    } else {
        (0x0002_0000, "the system immutable file flag needs root")
    };
    record_flags(&fx, "file", bit)?;
    let out = fx.out("without-root");
    let initial = fx.restore_all(&out).await?;
    assert!(initial.is_complete(), "{initial:#?}");
    assert_eq!(initial.metadata_warnings, [notice]);
    let a = fx.restored(&out, "d/a");
    let inode = fs::metadata(&a)?.ino();
    let repeat = fx.restore_all(&out).await?;
    assert!(repeat.is_complete(), "{repeat:#?}");
    assert_eq!(repeat.metadata_warnings, [notice]);
    assert_eq!((repeat.already, repeat.linked, repeat.bytes), (2, 1, 0));
    assert_eq!(fs::metadata(&a)?.ino(), inode);
    assert_eq!(fs::metadata(fx.restored(&out, "d/b"))?.ino(), inode);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_flag_the_volume_refuses_is_a_notice_on_either_run() -> Result<()> {
    // Linux filesystems can reject dirsync on regular files or drop it
    // from the written mask. Either way, only the flag is missing.
    const DIRSYNC: u64 = 0x1_0000;
    let fx = backup(1)?;
    fx.put("file", b"kept bytes")?;
    fx.run().await?;
    record_flags(&fx, "file", DIRSYNC)?;
    let out = fx.out("dirsync-on-a-file");
    let initial = fx.restore_all(&out).await?;
    assert!(initial.is_complete(), "{initial:#?}");
    let file = fx.restored(&out, "file");
    if flags(&file).is_ok_and(|bits| bits & DIRSYNC != 0) {
        eprintln!("The test filesystem accepts dirsync on a regular file.");
        return Ok(());
    }
    let before = change_time(&file)?;
    let repeat = fx.restore_all(&out).await?;
    assert!(repeat.is_complete(), "{repeat:#?}");
    assert!(
        initial.metadata_warnings.iter().any(|note| {
            note.contains("synchronous directory updates file flag could not be given")
        }),
        "{initial:#?}"
    );
    assert!(
        repeat
            .metadata_warnings
            .iter()
            .any(|note| { note.contains("synchronous directory updates file flag") }),
        "{repeat:#?}"
    );
    assert_eq!((repeat.already, repeat.bytes), (1, 0));
    assert_eq!(change_time(&file)?, before);
    Ok(())
}

#[tokio::test]
async fn symlink_flags_are_not_a_difference_on_either_run() -> Result<()> {
    let fx = backup(1)?;
    fs::create_dir_all(&fx.src)?;
    std::os::unix::fs::symlink("absent", fx.src.join("link"))?;
    fx.run().await?;
    record_flags(&fx, "symlink", NODUMP)?;
    let out = fx.out("symlink-flags");
    let initial = fx.restore_all(&out).await?;
    let repeat = fx.restore_all(&out).await?;
    assert_eq!(initial.others_already, 0, "{initial:#?}");
    assert_eq!(repeat.others_already, repeat.others_selected, "{repeat:#?}");
    let path = fx.restored(&out, "link");
    let stat = rustix::fs::statat(
        rustix::fs::CWD,
        &path,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )?;
    let given = file_flags::from_stat(&stat)
        .bits()
        .is_some_and(|bits| bits & NODUMP != 0);
    for report in [initial, repeat] {
        assert!(report.is_complete(), "{report:#?}");
        let warned = report
            .metadata_warnings
            .iter()
            .any(|note| note.starts_with("the nodump file flag"));
        assert_ne!(given, warned, "{report:#?}");
        assert_eq!(fs::read_link(&path)?, Path::new("absent"));
    }
    if !given {
        eprintln!("The test filesystem or system did not accept flags on symbolic links.");
    }
    Ok(())
}

#[cfg(target_os = "freebsd")]
#[tokio::test]
async fn a_no_unlink_directory_can_be_filled_again() -> Result<()> {
    const NO_UNLINK: u64 = 0x10;
    let fx = backup(1)?;
    fx.put("d/file", b"kept bytes")?;
    let source = fx.src.join("d");
    let out = fx.out("no-unlink");
    let dir = fx.restored(&out, "d");
    let _clear = ClearFlag(NO_UNLINK, vec![source.clone(), dir.clone()]);
    if let Err(err) = set(&source, NO_UNLINK, true) {
        if err
            .downcast_ref::<Errno>()
            .is_some_and(|&err| file_flags::unsupported(err))
        {
            eprintln!("The test filesystem does not support user no-unlink.");
            return Ok(());
        }
        return Err(err);
    }
    fx.run().await?;
    let initial = fx.restore_all(&out).await?;
    assert!(initial.is_complete(), "{initial:#?}");
    assert_eq!(flags(&dir)? & NO_UNLINK, NO_UNLINK);
    let inode = fs::metadata(&dir)?.ino();
    for overwrite in [false, true] {
        let file = fx.restored(&out, "d/file");
        fs::remove_file(&file)?;
        let repeat = fx.restore(&out, None, None, overwrite).await?;
        assert!(repeat.is_complete(), "{repeat:#?}");
        assert_eq!(fs::read(file)?, b"kept bytes");
        assert_eq!(flags(&dir)? & NO_UNLINK, NO_UNLINK);
        assert_eq!(fs::metadata(&dir)?.ino(), inode);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_saves_and_reports_a_persistent_inode_policy() -> Result<()> {
    const DAX: u64 = 0x0200_0000;
    let fx = backup(1)?;
    fx.put("file", b"fixed bytes")?;
    let path = fx.src.join("file");
    let handle = held(&path)?;
    let before = file_flags::read(handle.as_fd())?;
    if let Err(err) = file_flags::write(handle.as_fd(), before | DAX) {
        if file_flags::unsupported(err) || err == Errno::PERM {
            eprintln!("The test filesystem does not support the direct access flag.");
            return Ok(());
        }
        return Err(err.into());
    }
    if flags(&path)? & DAX == 0 {
        eprintln!("The test filesystem did not keep the direct access flag.");
        return Ok(());
    }
    fx.run().await?;
    fx.run().await?;
    let conn = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let (entries, saved): (i64, i64) = conn.query_row(
        "SELECT count(*), coalesce(max(flags), 0) FROM Entries WHERE kind = 'file'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(entries, 1);
    assert_ne!(u64::from_ne_bytes(saved.to_ne_bytes()) & DAX, 0);
    let report = fx.restore_all(&fx.out("reported-flags")).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|note| note.contains("direct access file flag was saved for reference")),
        "{report:#?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_flag_only_change_starts_a_new_entry() -> Result<()> {
    let fx = backup(1)?;
    fx.put("file", b"fixed bytes")?;
    let path = fx.src.join("file");
    let mtime = path.metadata()?.modified()?;
    fx.run().await?;
    // Allow the inode timestamps to move even on filesystems with a coarse tick.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    if !supports_nodump(&path)? {
        return Ok(());
    }
    assert_eq!(path.metadata()?.modified()?, mtime);
    fx.run().await?;
    let conn = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let mut stmt = conn.prepare(
        "SELECT first_version, flags_state, flags, content_id
         FROM Entries WHERE kind = 'file' ORDER BY first_version",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, u8>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let [old, new] = rows.as_slice() else {
        anyhow::bail!("expected two entries, got {rows:?}");
    };
    assert_eq!((old.0, new.0, old.3), (1, 2, new.3));
    assert_eq!(
        (
            new.1,
            new.2
                .map(|bits| u64::from_ne_bytes(bits.to_ne_bytes()) & NODUMP)
        ),
        (1, Some(NODUMP))
    );
    Ok(())
}

#[tokio::test]
async fn immutable_inode_can_be_finished_but_cannot_be_replaced() -> Result<()> {
    if cfg!(target_os = "linux") && !in_root_user_namespace()? {
        return Ok(());
    }

    let fx = backup(1)?;
    fx.put("d/a", b"immutable source")?;
    let [dir, a, b] = ["d", "d/a", "d/b"].map(|name| fx.src.join(name));
    fs::hard_link(&a, &b)?;
    let out = fx.out("immutable");
    let [out_dir, out_a, out_b] = ["d", "d/a", "d/b"].map(|name| fx.restored(&out, name));
    let _clear = ClearFlag(
        IMMUTABLE,
        vec![
            dir.clone(),
            a.clone(),
            b,
            out_dir.clone(),
            out_a.clone(),
            out_b.clone(),
        ],
    );
    if let Err(err) = set(&a, IMMUTABLE, true) {
        if err.downcast_ref::<Errno>().is_some_and(|&err| {
            file_flags::unsupported(err) || cfg!(target_os = "linux") && err == Errno::PERM
        }) {
            eprintln!("The test filesystem or user namespace refuses immutable flags.");
            fx.run().await?;
            record_flags(&fx, "file", IMMUTABLE)?;
            let report = fx.restore_all(&out).await?;
            assert!(report.is_complete(), "{report:#?}");
            assert!(
                report
                    .metadata_warnings
                    .iter()
                    .any(|warning| warning.contains("immutable file flag could not be given")),
                "{report:#?}"
            );
            let repeat = fx.restore_all(&out).await?;
            assert!(repeat.is_complete(), "{repeat:#?}");
            assert_eq!((repeat.already, repeat.bytes), (2, 0));
            return Ok(());
        }
        return Err(err);
    }
    // A directory must stay mutable until both names have been placed.
    set(&dir, IMMUTABLE, true)?;
    fx.run().await?;
    let restored = fx.restore_all(&out).await?;
    assert!(
        restored.is_complete() && restored.metadata_warnings.is_empty(),
        "{restored:#?}"
    );
    for path in [&out_dir, &out_a, &out_b] {
        assert_eq!(flags(path)? & IMMUTABLE, IMMUTABLE);
    }
    let inode = fs::metadata(&out_a)?.ino();
    assert_eq!(fs::metadata(&out_b)?.ino(), inode);
    let again = fx.restore_all(&out).await?;
    assert!(
        again.is_complete() && again.metadata_warnings.is_empty(),
        "{again:#?}"
    );

    assert_directory_unchanged(&out_dir, async || {
        let rejected = fx.restore(&out, None, None, true).await?;
        assert!(
            rejected.failed.iter().any(|(path, _)| path == &dir),
            "{rejected:#?}"
        );
        Ok(())
    })
    .await?;
    assert_eq!(flags(&out_dir)? & IMMUTABLE, IMMUTABLE);

    // Expose the file to the overwrite path without lifting its own flag.
    set(&out_dir, IMMUTABLE, false)?;
    let before = change_time(&out_a)?;
    let overwritten = fx.restore(&out, None, None, true).await?;
    assert!(
        overwritten
            .failed
            .iter()
            .any(|(path, _)| path == &fx.src.join("d/a")),
        "{overwritten:#?}"
    );
    assert_eq!(change_time(&out_a)?, before);
    assert_eq!(flags(&out_a)? & IMMUTABLE, IMMUTABLE);
    assert_eq!(fs::metadata(&out_a)?.ino(), inode);
    assert_eq!(fs::read(out_a)?, b"immutable source");
    assert_eq!(flags(&out_dir)? & IMMUTABLE, 0);
    assert_eq!(fs::read_dir(out_dir)?.count(), 2);
    assert!(overwritten.left_behind.is_empty(), "{overwritten:#?}");
    Ok(())
}

fn in_root_user_namespace() -> Result<bool> {
    if System::NATIVE != System::Linux || !rustix::process::geteuid().is_root() {
        return Ok(false);
    }
    let map = fs::read_to_string("/proc/self/uid_map")?;
    Ok(map.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"])
}
