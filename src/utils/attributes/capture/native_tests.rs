//! ACLs made by the system's own tools, compared with bytes written by hand.

use super::*;
#[cfg(target_os = "freebsd")]
use anyhow::Context as _;
use anyhow::{Result, ensure};
use std::{fs::File, os::fd::AsFd as _, path::Path, process::Command};

fn tool(program: &str, args: &[&str], path: &Path) -> Result<()> {
    let output = Command::new(program).args(args).arg(path).output()?;
    ensure!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

type Acls = Vec<(u8, Vec<u8>)>;

/// The look and its ACLs by type.
fn acls_of(path: &Path) -> Result<(Snapshot, Acls)> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let look = super::super::stable(
        file.as_fd(),
        Observed::of(&metadata),
        metadata.is_dir(),
        true,
        None,
    );
    let acls = look
        .data
        .as_deref()
        .into_iter()
        .flat_map(|data| encoding::members(data))
        .filter(|(kind, ..)| *kind != XATTR)
        .map(|(kind, _, value)| (kind, value.to_vec()))
        .collect();
    Ok((look, acls))
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acls_are_saved_as_chmod_made_them() -> Result<()> {
    const EVERYONE: [u8; 16] = [
        0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0, 0, 0, 0x0c,
    ];
    const ROOT: [u8; 16] = [
        0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa, 0, 0, 0, 0,
    ];
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("file");
    File::create(&file)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (ABSENT, State::Absent));
    assert_eq!(acls, []);

    tool("/bin/chmod", &["+a", "root allow read"], &file)?;
    tool("/bin/chmod", &["+a", "everyone deny delete"], &file)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (RECORDED, State::Present));
    assert_eq!(look.missing & ACL_KIND, 0);
    let expected = [
        &words(&[0, 2])[..],
        &EVERYONE,
        &words(&[2, 0x10]),
        &ROOT,
        &words(&[1, 0x02]),
    ]
    .concat();
    assert_eq!(acls, [(MACOS_ACL, expected)]);

    let inherited = "everyone allow list,file_inherit,directory_inherit";
    tool("/bin/chmod", &["+a", inherited], dir.path())?;
    let (_, acls) = acls_of(dir.path())?;
    let expected = [&words(&[0, 1])[..], &EVERYONE, &words(&[0x61, 0x02])].concat();
    assert_eq!(acls, [(MACOS_ACL, expected)]);

    tool("/bin/chmod", &["-N"], &file)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (ABSENT, State::Absent));
    assert_eq!(acls, []);
    Ok(())
}

/// A directory on a volume mounted with this kind of ACL. The tests that need
/// one are skipped without it.
#[cfg(target_os = "freebsd")]
fn volume(variable: &str) -> Result<Option<tempfile::TempDir>> {
    let Some(path) = std::env::var_os(variable) else {
        eprintln!("Skipping the ACL test: {variable} names no volume");
        return Ok(None);
    };
    Ok(Some(tempfile::tempdir_in(path)?))
}

#[cfg(target_os = "freebsd")]
fn with_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(mode),
    )?)
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_nfs4_acls_are_saved_as_setfacl_made_them() -> Result<()> {
    let Some(dir) = volume("BACKUP_TEST_NFS4_ACLS")? else {
        return Ok(());
    };
    let ace = |kind, flags, mask, who: &[u8]| {
        let len = u32::try_from(who.len()).unwrap_or_default();
        let mut ace = words(&[kind, flags, mask, len]);
        ace.extend(who);
        ace.resize(ace.len().next_multiple_of(4), 0);
        ace
    };
    let file = dir.path().join("file");
    File::create(&file)?;
    with_mode(&file, 0o640)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (ABSENT, State::Absent));
    assert_eq!(acls, [], "the mode says it all");

    tool("/bin/setfacl", &["-a", "0", "u:1001:wp::deny"], &file)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (RECORDED, State::Present));
    let expected = [
        words(&[4]),
        ace(1, 0, 0x06, b"1001"),
        ace(0, 0, 0x001e_019f, b"OWNER@"),
        ace(0, 0, 0x0012_0089, b"GROUP@"),
        ace(0, 0, 0x0012_0088, b"EVERYONE@"),
    ]
    .concat();
    assert_eq!(acls, [(NFS4_ACL, expected)]);

    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub)?;
    tool("/bin/setfacl", &["-a", "0", "g:1002:rx:fd:allow"], &sub)?;
    let (look, acls) = acls_of(&sub)?;
    assert_eq!((look.access, look.default), (RECORDED, ABSENT));
    let (kind, value) = acls.first().context("no ACL on the directory")?;
    assert_eq!(*kind, NFS4_ACL);
    let first = ace(0, 0x43, 0x21, b"1002");
    assert_eq!(value.get(4..4 + first.len()), Some(first.as_slice()));

    tool("/bin/setfacl", &["-b"], &file)?;
    assert_eq!(acls_of(&file)?.1, []);
    Ok(())
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_posix_acls_are_saved_in_the_form_of_linux() -> Result<()> {
    const NONE: u32 = u32::MAX;
    let Some(dir) = volume("BACKUP_TEST_POSIX_ACLS")? else {
        return Ok(());
    };
    let acl = |entries: &[(u16, u16, u32)]| {
        let mut raw = 2_u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            raw.extend(tag.to_le_bytes());
            raw.extend(perm.to_le_bytes());
            raw.extend(id.to_le_bytes());
        }
        raw
    };
    let file = dir.path().join("file");
    File::create(&file)?;
    with_mode(&file, 0o640)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (ABSENT, State::Absent));
    assert_eq!(acls, [], "the mode says it all");

    tool("/bin/setfacl", &["-m", "g:1002:r,u:1001:rw"], &file)?;
    let (look, acls) = acls_of(&file)?;
    assert_eq!((look.access, look.acl_state), (RECORDED, State::Present));
    let expected = acl(&[
        (1, 6, NONE),
        (2, 6, 1001),
        (4, 4, NONE),
        (8, 4, 1002),
        (16, 6, NONE),
        (32, 0, NONE),
    ]);
    assert_eq!(acls, [(POSIX_ACCESS, expected)]);

    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub)?;
    let default = "u::rwx,u:1001:r,g::rx,o::";
    tool("/bin/setfacl", &["-d", "-m", default], &sub)?;
    let (look, acls) = acls_of(&sub)?;
    assert_eq!((look.access, look.default), (ABSENT, RECORDED));
    let expected = acl(&[
        (1, 7, NONE),
        (2, 4, 1001),
        (4, 5, NONE),
        (16, 5, NONE),
        (32, 0, NONE),
    ]);
    assert_eq!(acls, [(POSIX_DEFAULT, expected)]);
    Ok(())
}
