//! Restore lists made with the native tools and compare their stored bytes.

use super::*;
use crate::{
    engine::testing::acl_volume,
    utils::attributes::restore::{Slot, read_acl},
};
use std::{fs::File, os::fd::AsFd as _, process::Command};

struct Native {
    #[cfg(target_os = "macos")]
    _clear: crate::engine::testing::ClearMacAcls,
    fixture: Fixture,
}

impl Native {
    fn new() -> Result<Option<Self>> {
        let volume = acl_volume("BACKUP_TEST_NFS4_ACLS")?;
        let tmp = match volume {
            Some(path) => TempRoot::new_in(&path)?,
            #[cfg(target_os = "macos")]
            None => TempRoot::new()?,
            #[cfg(target_os = "freebsd")]
            None => return Ok(None),
        };
        #[cfg(target_os = "macos")]
        let clear = crate::engine::testing::ClearMacAcls::new(tmp.path());
        Ok(Some(Self {
            #[cfg(target_os = "macos")]
            _clear: clear,
            fixture: backup_in(tmp, 1)?,
        }))
    }
}

fn tool(program: &str, args: &[&str], path: &Path) -> Result<()> {
    let output = Command::new(program).args(args).arg(path).output()?;
    anyhow::ensure!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn deny_delete(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    return tool("/bin/chmod", &["+a", "everyone deny delete"], path);
    #[cfg(target_os = "freebsd")]
    return tool("/bin/setfacl", &["-a", "0", "everyone@:d::deny"], path);
}

fn inheritable(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    return tool(
        "/bin/chmod",
        &["+a", "everyone allow read,file_inherit,directory_inherit"],
        path,
    );
    #[cfg(target_os = "freebsd")]
    {
        let uid = if rustix::process::geteuid().as_raw() == 12345 {
            12346
        } else {
            12345
        };
        tool(
            "/bin/setfacl",
            &["-a", "0", &format!("u:{uid}:r:fd:allow")],
            path,
        )
    }
}

fn acl(path: &Path) -> Result<Option<(u8, Vec<u8>)>> {
    Ok(read_acl(File::open(path)?.as_fd(), Slot::Access)?)
}

fn mode(path: &Path) -> Result<u32> {
    Ok(path.metadata()?.mode() & 0o7777)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
}

fn assert_saved_time(src: &Path, dst: &Path) -> Result<()> {
    let (src, dst) = (src.metadata()?, dst.metadata()?);
    assert_eq!(
        (dst.mtime(), dst.mtime_nsec()),
        (src.mtime(), src.mtime_nsec())
    );
    Ok(())
}

fn assert_saved(src: &Path, dst: &Path) -> Result<()> {
    let wanted = acl(src)?.context("native tool did not create an access ACL")?;
    assert_eq!(acl(dst)?, Some(wanted));
    assert_eq!(mode(dst)?, mode(src)?);
    let (from, to) = (src.metadata()?, dst.metadata()?);
    assert_eq!((to.uid(), to.gid()), (from.uid(), from.gid()));
    assert_saved_time(src, dst)
}

#[tokio::test]
async fn whole_lists_come_back_byte_for_byte_with_modes_and_times() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("parent/plain", b"plain file")?;
    set_mode(&fx.src.join("parent"), 0o755)?;
    set_mode(&fx.src.join("parent/plain"), 0o644)?;
    inheritable(&fx.src.join("parent"))?;
    fx.put("parent/inherited/file", b"inherited file")?;
    let parent_time = fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
    File::open(fx.src.join("parent"))?.set_times(parent_time)?;
    fx.put("deny", b"deny delete")?;
    set_mode(&fx.src.join("deny"), 0o644)?;
    deny_delete(&fx.src.join("deny"))?;
    fx.run().await?;

    // The restore must strip inherited entries from the directories it
    // makes beneath this user-chosen destination.
    let out = fx.out("restore");
    fs::create_dir(&out)?;
    inheritable(&out)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(report.metadata_warnings.is_empty(), "{report:#?}");
    for name in [
        "parent",
        "parent/inherited",
        "parent/inherited/file",
        "deny",
    ] {
        assert_saved(&fx.src.join(name), &fx.restored(&out, name))?;
    }
    let plain = fx.restored(&out, "parent/plain");
    assert_eq!(acl(&plain)?, None);
    assert_eq!(mode(&plain)?, 0o644);
    assert_eq!(acl(&fx.restored(&out, ""))?, None);

    let parent = fx.restored(&out, "parent");
    let before = parent.metadata()?;
    let report = fx.restore_all(&out).await?;
    assert!(
        report.is_complete() && report.metadata_warnings.is_empty(),
        "{report:#?}"
    );
    let now = parent.metadata()?;
    assert_eq!(
        (now.ctime(), now.ctime_nsec()),
        (before.ctime(), before.ctime_nsec())
    );

    // A stage created inside an existing, matching inheritable directory
    // must lose its inherited access before this plain file is put in it.
    fs::remove_file(&plain)?;
    File::open(&parent)?.set_times(parent_time)?;
    let report = fx.restore_all(&out).await?;
    assert!(
        report.is_complete() && report.metadata_warnings.is_empty(),
        "{report:#?}"
    );
    assert_eq!(acl(&plain)?, None);
    assert_eq!(mode(&plain)?, 0o644);
    assert_eq!(report.others_given, 0, "{report:#?}");
    assert_saved(&fx.src.join("parent"), &parent)?;
    let report = fx
        .restore(&out, Some(fx.src.join("parent").as_os_str()), None, true)
        .await?;
    assert!(
        report.is_complete() && report.metadata_warnings.is_empty(),
        "{report:#?}"
    );
    assert_eq!(report.others_given, 0, "{report:#?}");
    assert_saved(&fx.src.join("parent"), &parent)?;
    Ok(())
}

#[tokio::test]
async fn different_whole_directory_lists_are_refused_even_with_wider_modes() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("d/file", b"restored after admission")?;
    set_mode(&fx.src.join("d"), 0o755)?;
    fx.run().await?;
    let out = fx.out("refused");
    let dir = fx.restored(&out, "d");
    fs::create_dir_all(&dir)?;
    set_mode(&dir, 0o755)?;
    inheritable(&dir)?;
    let local = acl(&dir)?.context("different directory ACL")?;
    let selection = select(&fx.cfg, "t", None, None)?.context("version")?;
    let report = restore(
        selection,
        &fx.mnemonic,
        &RestoreOptions {
            into: out.clone(),
            wider_modes: true,
            temp_dir: None,
            overwrite: false,
        },
    )
    .await?;
    assert!(
        report
            .failed
            .iter()
            .any(|(_, why)| why.contains("its access ACL") && why.contains("--overwrite")),
        "{report:#?}"
    );
    assert!(!dir.join("file").exists());
    assert_eq!(acl(&dir)?, Some(local));
    let report = fx.restore(&out, None, None, true).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|note| note.contains("existing ACL corrected")),
        "{report:#?}"
    );
    assert_eq!(acl(&dir)?, None);
    assert_eq!(fs::read(dir.join("file"))?, b"restored after admission");
    Ok(())
}

#[tokio::test]
async fn a_volume_without_whole_lists_accepts_the_private_file_on_repeat() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let Some(volume) = acl_volume("BACKUP_TEST_NO_ACLS")? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("deny", b"still restored")?;
    set_mode(&fx.src.join("deny"), 0o644)?;
    deny_delete(&fx.src.join("deny"))?;
    fx.run().await?;
    let other = TempRoot::new_in(&volume)?;
    #[cfg(target_os = "macos")]
    let _clear_other = crate::engine::testing::ClearMacAcls::new(other.path());
    let out = other.path().join("restore");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|note| note.contains("safe plain permissions used"))
    );
    #[cfg(target_os = "macos")]
    assert!(report.unread_attribute_values.is_empty(), "{report:#?}");
    let file = fx.restored(&out, "deny");
    assert_eq!(mode(&file)?, 0o600);
    assert_eq!(fs::read(file)?, b"still restored");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(report.already, 1, "{report:#?}");
    assert_eq!(
        report
            .metadata_warnings
            .iter()
            .filter(|note| note.contains("safe plain permissions used"))
            .count(),
        1,
        "{report:#?}"
    );
    #[cfg(target_os = "macos")]
    assert!(report.unread_attribute_values.is_empty(), "{report:#?}");
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn delete_denials_split_names_and_refuse_overwriting_the_old_file() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("a", b"on record")?;
    fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
    set_mode(&fx.src.join("a"), 0o644)?;
    deny_delete(&fx.src.join("a"))?;
    fx.run().await?;
    let out = fx.out("restore");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|note| note.contains("kept apart"))
    );
    let (a, b) = (fx.restored(&out, "a"), fx.restored(&out, "b"));
    assert_saved(&fx.src.join("a"), &a)?;
    assert_saved(&fx.src.join("b"), &b)?;
    assert_ne!(a.metadata()?.ino(), b.metadata()?.ino());

    tool("/bin/chmod", &["-N"], &b)?;
    fs::remove_file(&b)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_saved(&fx.src.join("b"), &b)?;
    assert_ne!(a.metadata()?.ino(), b.metadata()?.ino());

    fs::write(&a, b"kept local")?;
    let local = (a.metadata()?.ino(), acl(&a)?, mode(&a)?);
    let report = fx
        .restore(&out, Some(fx.src.join("a").as_os_str()), None, true)
        .await?;
    assert_eq!(report.failed.len(), 1, "{report:#?}");
    assert!(report.left_behind.is_empty(), "{report:#?}");
    assert_eq!((a.metadata()?.ino(), acl(&a)?, mode(&a)?), local);
    assert_eq!(fs::read(&a)?, b"kept local");
    assert_eq!(fs::read_dir(a.parent().context("parent")?)?.count(), 2);
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn deny_only_directory_is_kept_but_missing_recorded_access_stays_private() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("plain/file", b"plain")?;
    fx.put("listed/file", b"listed")?;
    set_mode(&fx.src.join("plain"), 0o755)?;
    set_mode(&fx.src.join("listed"), 0o755)?;
    for name in ["plain", "listed"] {
        File::open(fx.src.join(name))?
            .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))?;
        rustix::fs::fsetxattr(
            File::open(fx.src.join(name))?,
            "com.example.restore-test",
            b"recorded",
            rustix::fs::XattrFlags::empty(),
        )?;
    }
    inheritable(&fx.src.join("listed"))?;
    fx.run().await?;
    let out = fx.out("kept");
    for (name, bits) in [("plain", 0o755), ("listed", 0o700)] {
        let dir = fx.restored(&out, name);
        fs::create_dir_all(&dir)?;
        set_mode(&dir, 0o755)?;
        deny_delete(&dir)?;
        let before = acl(&dir)?;
        let report = fx
            .restore(&out, Some(fx.src.join(name).as_os_str()), None, false)
            .await?;
        assert!(report.failed.is_empty(), "{report:#?}");
        assert!(
            report
                .metadata_warnings
                .iter()
                .any(|note| note.contains("existing ACL left alone")),
            "{report:#?}"
        );
        assert_eq!(acl(&dir)?, before);
        assert_eq!(mode(&dir)?, bits);
        assert!(dir.join("file").is_file());
        assert_saved_time(&fx.src.join(name), &dir)?;
        let mut value = [0; 8];
        assert_eq!(
            rustix::fs::fgetxattr(File::open(dir)?, "com.example.restore-test", &mut value)?,
            value.len()
        );
        assert_eq!(&value, b"recorded");
    }
    let dir = fx.restored(&out, "plain");
    fs::remove_file(dir.join("file"))?;
    tool("/bin/chmod", &["+a", "everyone deny delete_child"], &dir)?;
    let report = fx
        .restore(&out, Some(fx.src.join("plain").as_os_str()), None, false)
        .await?;
    assert!(
        report
            .failed
            .iter()
            .any(|(_, why)| why.contains("Remove the macOS ACL denial")),
        "{report:#?}"
    );
    assert!(report.left_behind.is_empty(), "{report:#?}");
    assert_eq!(fs::read_dir(dir)?.count(), 0);
    Ok(())
}

/// Somebody else is denied, and an entry before the denial allows.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_denial_that_does_not_bind_the_restorer_refuses_nothing() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    for name in ["other", "first"] {
        fx.put(&format!("{name}/file"), b"lost and wanted")?;
        set_mode(&fx.src.join(name), 0o755)?;
    }
    tool(
        "/bin/chmod",
        &["+a", "user:nobody deny delete_child"],
        &fx.src.join("other"),
    )?;
    let first = fx.src.join("first");
    tool("/bin/chmod", &["+a", "everyone deny delete_child"], &first)?;
    tool(
        "/bin/chmod",
        &["+a#", "0", "everyone allow delete_child"],
        &first,
    )?;
    fx.run().await?;
    let out = fx.out("not-bound");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    for name in ["other", "first"] {
        let at = fx.restored(&out, name);
        assert_saved(&fx.src.join(name), &at)?;
        fs::remove_file(at.join("file"))?;
    }
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert!(report.left_behind.is_empty(), "{report:#?}");
    for name in ["other", "first"] {
        let at = fx.restored(&out, name);
        assert_eq!(fs::read(at.join("file"))?, b"lost and wanted");
        assert_saved(&fx.src.join(name), &at)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_matching_list_does_not_waive_the_directory_mode_check() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("d/file", b"restricted by the directory")?;
    set_mode(&fx.src.join("d"), 0o700)?;
    inheritable(&fx.src.join("d"))?;
    fx.run().await?;
    let out = fx.out("wider-mode");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    let at = fx.restored(&out, "d");
    fs::remove_file(at.join("file"))?;
    set_mode(&at, 0o777)?;
    assert_eq!(acl(&at)?, acl(&fx.src.join("d"))?);

    let report = fx
        .restore(&out, Some(fx.src.join("d/file").as_os_str()), None, false)
        .await?;
    assert!(
        report
            .failed
            .iter()
            .any(|(_, why)| why.contains("gives others more") && why.contains("--overwrite")),
        "{report:#?}"
    );
    assert!(!at.join("file").exists());
    assert_eq!(mode(&at)?, 0o777);

    let filling = at.clone();
    let report = BEFORE_SETTLE
        .scope(
            Box::new(move || {
                assert!(filling.join("file").is_file());
                assert_eq!(mode(&filling)?, 0o700);
                Ok(())
            }),
            fx.restore_all(&out),
        )
        .await?;
    assert!(
        report.is_complete() && report.metadata_warnings.is_empty(),
        "{report:#?}"
    );
    assert_saved(&fx.src.join("d"), &at)?;
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_leftover_stage_keeps_a_blocking_directory_list_off() -> Result<()> {
    let Some(native) = Native::new()? else {
        return Ok(());
    };
    let fx = &native.fixture;
    fx.put("d/file", b"restored first")?;
    set_mode(&fx.src.join("d"), 0o755)?;
    tool(
        "/bin/chmod",
        &["+a", "everyone deny delete_child"],
        &fx.src.join("d"),
    )?;
    fx.run().await?;
    let out = fx.out("leftover");
    let at = fx.restored(&out, "d");
    let stale = at.join(".backup-restore.ffffffffffffffffffffffffffffffff.1.tmp");
    let folder = stale.clone();
    let report = BEFORE_SETTLE
        .scope(
            Box::new(move || Ok(fs::create_dir(&folder)?)),
            fx.restore_all(&out),
        )
        .await?;
    assert!(
        report
            .metadata_warnings
            .iter()
            .any(|note| note.contains("safe plain permissions used"))
    );
    assert_eq!(mode(&at)?, 0o700);
    assert_eq!(acl(&at)?, None);
    assert_eq!(fs::read(at.join("file"))?, b"restored first");
    assert!(stale.is_dir());
    fs::remove_dir(stale)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_saved(&fx.src.join("d"), &at)?;
    tool("/bin/chmod", &["-N"], &at)?;
    fs::remove_file(at.join("file"))?;
    tool("/bin/chmod", &["+a", "everyone deny delete_child"], &at)?;
    assert_eq!(acl(&at)?, acl(&fx.src.join("d"))?);
    for target in ["d", "d/file"] {
        let report = fx
            .restore(&out, Some(fx.src.join(target).as_os_str()), None, false)
            .await?;
        assert!(
            report
                .failed
                .iter()
                .any(|(_, why)| why.contains("Remove the macOS ACL denial")),
            "{report:#?}"
        );
        assert!(report.left_behind.is_empty(), "{report:#?}");
        assert_eq!(fs::read_dir(&at)?.count(), 0);
    }
    Ok(())
}
