//! POSIX ACLs of FreeBSD, made and read by the system's own tools on a volume
//! mounted with them. The tests are skipped without one.

use super::*;
use std::process::Command;

fn tool(program: &str, args: &[&str], path: &Path) -> Result<String> {
    let output = Command::new(program).args(args).arg(path).output()?;
    anyhow::ensure!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn setfacl(args: &[&str], path: &Path) -> Result<()> {
    tool("/bin/setfacl", args, path).map(drop)
}

/// The access ACL and, of a directory, the default ACL.
fn getfacl(path: &Path) -> Result<(String, String)> {
    let default = if path.is_dir() {
        tool("/bin/getfacl", &["-q", "-n", "-d"], path)?
    } else {
        String::new()
    };
    Ok((tool("/bin/getfacl", &["-q", "-n"], path)?, default))
}

fn mode(path: &Path) -> Result<u32> {
    Ok(path.metadata()?.permissions().mode() & 0o7777)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
}

fn backup() -> Result<Option<Fixture>> {
    let Some(volume) = std::env::var_os("BACKUP_TEST_POSIX_ACLS") else {
        eprintln!("Skipping the ACL test: BACKUP_TEST_POSIX_ACLS names no volume");
        return Ok(None);
    };
    backup_in(TempRoot::new_in(Path::new(&volume))?, 1).map(Some)
}

#[tokio::test]
async fn posix_acls_come_back_as_setfacl_made_them() -> Result<()> {
    let Some(fx) = backup()? else {
        return Ok(());
    };
    fx.put("d/file", b"round trip")?;
    fx.put("d/plain", b"without one")?;
    let (dir, file) = (fx.src.join("d"), fx.src.join("d/file"));
    set_mode(&fx.src.join("d/plain"), 0o640)?;
    setfacl(&["-m", "u:1001:---,g:1002:rw-,m::r--"], &file)?;
    setfacl(&["-m", "u:1001:r-x,g::r-x,m::r-x"], &dir)?;
    let default = "u::rwx,u:1001:rwx,g::r-x,m::r-x,o::---";
    setfacl(&["-d", "-m", default], &dir)?;
    set_mode(&file, 0o4440)?;
    let expected = [&dir, &file].map(|path| (getfacl(path), mode(path)));
    fx.run().await?;

    let out = fx.out("round-trip");
    for overwrite in [false, true] {
        let report = fx.restore(&out, None, None, overwrite).await?;
        assert!(
            report.is_complete() && report.metadata_warnings.is_empty(),
            "{report:#?}"
        );
        for (name, (acls, bits)) in ["d", "d/file"].iter().zip(&expected) {
            let path = fx.restored(&out, name);
            assert_eq!(Some(getfacl(&path)?), acls.as_ref().ok().cloned(), "{name}");
            assert_eq!(Some(mode(&path)?), bits.as_ref().ok().copied(), "{name}");
        }
        // Nothing of the default ACL of its directory.
        let plain = fx.restored(&out, "d/plain");
        assert_eq!(mode(&plain)?, 0o640);
        assert!(!getfacl(&plain)?.0.contains("1001"));
    }

    let file = fx.restored(&out, "d/file");
    setfacl(&["-m", "u:1003:r--,m::r--"], &file)?;
    let local = getfacl(&file)?;
    let report = fx.restore_all(&out).await?;
    assert_eq!(report.metadata_warnings.len(), 1, "{report:#?}");
    assert_eq!(getfacl(&file)?, local);
    let report = fx.restore(&out, None, None, true).await?;
    assert!(report.metadata_warnings.is_empty(), "{report:#?}");
    assert!(!getfacl(&file)?.0.contains("1003"));
    Ok(())
}

#[tokio::test]
async fn a_volume_without_posix_acls_gets_a_mode_that_opens_nothing() -> Result<()> {
    let Some(fx) = backup()? else {
        return Ok(());
    };
    let Some(volume) = std::env::var_os("BACKUP_TEST_NO_ACLS") else {
        eprintln!("Skipping the ACL test: BACKUP_TEST_NO_ACLS names no volume");
        return Ok(());
    };
    let other = TempRoot::new_in(Path::new(&volume))?;
    let probe = other.path().join("probe");
    fs::write(&probe, b"")?;
    assert!(setfacl(&["-m", "u:1001:r--,m::r--"], &probe).is_err());
    fx.put("file", b"closed to 1001")?;
    let file = fx.src.join("file");
    set_mode(&file, 0o644)?;
    setfacl(&["-m", "u:1001:---,m::r--"], &file)?;
    fx.run().await?;

    let out = other.path().join("out");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:#?}");
    assert_eq!(report.metadata_warnings.len(), 1, "{report:#?}");
    let restored = fx.restored(&out, "file");
    assert_eq!(fs::read(&restored)?, b"closed to 1001");
    assert_eq!(mode(&restored)? & 0o077, 0);
    Ok(())
}

#[test]
fn taking_a_posix_acl_away_leaves_the_mode() -> Result<()> {
    use crate::utils::attributes::restore::{Slot, acl_absent, acl_present, clear_acl};
    use std::os::fd::AsFd as _;

    let Some(fx) = backup()? else {
        return Ok(());
    };
    setfacl(&["-m", "u:1001:rwx,g::rwx,m::r-x"], &fx.src)?;
    setfacl(&["-d", "-m", "u::rwx,g::r-x,o::---"], &fx.src)?;
    let before = mode(&fx.src)?;
    let dir = File::open(&fx.src)?;
    for slot in [Slot::Access, Slot::Default] {
        assert!(acl_present(dir.as_fd(), slot), "{slot:?}");
        assert!(clear_acl(dir.as_fd(), slot), "{slot:?}");
        assert!(acl_absent(dir.as_fd(), slot), "{slot:?}");
    }
    assert_eq!(mode(&fx.src)?, before);
    let (access, default) = getfacl(&fx.src)?;
    assert!(!access.contains("1001") && default.trim().is_empty());
    Ok(())
}
