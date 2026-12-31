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
    let volume = crate::engine::testing::acl_volume(variable)?;
    Ok(volume.map(tempfile::tempdir_in).transpose()?)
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

/// Give and take away the kind of ACL that can deny.
#[cfg(target_os = "macos")]
use crate::utils::attributes::platform::{give_macos as give, take_macos as take};
#[cfg(target_os = "freebsd")]
use crate::utils::attributes::platform::{give_nfs4 as give, take_nfs4 as take};

/// One line for each thing tried, compared as a whole: a run on the system
/// says all that differs at once.
struct Tried(Vec<String>);

impl Tried {
    fn note<T>(&mut self, what: &str, result: std::io::Result<T>) {
        self.0.push(match result {
            Ok(_) => format!("{what}: ok"),
            Err(err) => format!("{what}: {:?}", err.kind()),
        });
    }

    fn say(&mut self, what: &str, holds: bool) {
        self.0.push(format!("{what}: {holds}"));
    }
}

/// Deny everybody a right, with the system's own tool.
fn deny(right: &str, path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    return tool(
        "/bin/chmod",
        &["+a", &format!("everyone deny {right}")],
        path,
    );
    #[cfg(target_os = "freebsd")]
    return tool(
        "/bin/setfacl",
        &["-a", "0", &format!("everyone@:{right}::deny")],
        path,
    );
}

/// A directory for entries that deny their own removal. However the test ends,
/// the system's own tool takes their ACLs away before the directory goes.
struct Denying(tempfile::TempDir);

impl Denying {
    fn new() -> Result<Option<Self>> {
        #[cfg(target_os = "macos")]
        return Ok(Some(Self(tempfile::tempdir()?)));
        #[cfg(target_os = "freebsd")]
        return Ok(volume("BACKUP_TEST_NFS4_ACLS")?.map(Self));
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

#[cfg(target_os = "macos")]
impl Drop for Denying {
    fn drop(&mut self) {
        if let Err(err) = tool("/bin/chmod", &["-R", "-N"], self.path()) {
            eprintln!(
                "The ACLs below {} stay: {err}",
                crate::utils::format::escaped_path(self.path())
            );
        }
    }
}

fn left_to_the_owner() -> Vec<String> {
    // On macOS the ACL is beside the mode, and what it denies the owner is
    // denied. On FreeBSD a new mode replaces the ACL, an ACL sets the mode,
    // and a directory in which one may write lets its entries go.
    let mac = cfg!(target_os = "macos");
    let refused = |denied: bool| {
        if mac && denied {
            "PermissionDenied"
        } else {
            "ok"
        }
    };
    let mut expected = Vec::new();
    for right in ["delete", "writeattr", "writesecurity"] {
        let kept = mac.to_string();
        for (what, answer) in [
            ("link", "ok"),
            ("rename", refused(right == "delete")),
            ("times", refused(right == "writeattr")),
            ("chmod", "ok"),
            ("the ACL after a chmod is the same", kept.as_str()),
            ("take", "ok"),
            ("gone", "true"),
            ("mode after taking 600", "true"),
            ("chmod back", "ok"),
            ("give", "ok"),
            ("given back as it was", "true"),
            ("mode after giving 640", "true"),
            ("remove", refused(right == "delete")),
        ] {
            expected.push(format!("{right}: {what}: {answer}"));
        }
    }
    expected
}

/// What a restore can still do to an entry that has such an ACL, through the
/// file it holds open: this decides when the ACL is given.
#[test]
fn what_a_denying_acl_leaves_to_the_owner() -> Result<()> {
    use rustix::fs::{AtFlags, Mode, linkat, renameat, unlinkat};
    use std::os::unix::fs::PermissionsExt as _;

    let Some(dir) = Denying::new()? else {
        return Ok(());
    };
    let at = File::open(dir.path())?;
    let mode =
        |file: &File| Ok::<_, std::io::Error>(file.metadata()?.permissions().mode() & 0o7777);
    let mut tried = Tried(Vec::new());
    for right in ["delete", "writeattr", "writesecurity"] {
        let path = dir.path().join(right);
        let file = File::create(&path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        let flag = match right {
            _ if cfg!(target_os = "macos") => right,
            "delete" => "d",
            "writeattr" => "A",
            _ => "C",
        };
        deny(flag, &path)?;
        let (_, before) = acls_of(&path)?;
        let (kind, saved) = before
            .first()
            .ok_or_else(|| anyhow::anyhow!("no ACL"))?
            .clone();
        let moved = format!("{right} moved");
        let linked = format!("{right} linked");
        tried.note(
            &format!("{right}: link"),
            linkat(&at, right, &at, &linked, AtFlags::empty()).map_err(Into::into),
        );
        tried.note(
            &format!("{right}: rename"),
            renameat(&at, right, &at, &moved).map_err(Into::into),
        );
        let here = if dir.path().join(&moved).exists() {
            moved
        } else {
            right.to_string()
        };
        let time = std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH);
        tried.note(&format!("{right}: times"), file.set_times(time));
        tried.note(
            &format!("{right}: chmod"),
            rustix::fs::fchmod(&file, Mode::from_bits_truncate(0o600)).map_err(Into::into),
        );
        let same =
            |file: &File| super::acls(file.as_fd(), false).0 == Acl::Found(kind, saved.clone());
        tried.say(
            &format!("{right}: the ACL after a chmod is the same"),
            same(&file),
        );
        tried.note(&format!("{right}: take"), take(file.as_fd()));
        tried.say(
            &format!("{right}: gone"),
            super::acls(file.as_fd(), false).0 == Acl::Absent,
        );
        tried.say(
            &format!("{right}: mode after taking 600"),
            mode(&file)? == 0o600,
        );
        tried.note(
            &format!("{right}: chmod back"),
            rustix::fs::fchmod(&file, Mode::from_bits_truncate(0o640)).map_err(Into::into),
        );
        tried.note(&format!("{right}: give"), give(file.as_fd(), &saved));
        tried.say(&format!("{right}: given back as it was"), same(&file));
        tried.say(
            &format!("{right}: mode after giving 640"),
            mode(&file)? == 0o640,
        );
        tried.note(
            &format!("{right}: remove"),
            unlinkat(&at, here.as_str(), AtFlags::empty()).map_err(Into::into),
        );
    }
    let expected = left_to_the_owner();
    assert_eq!(tried.0, expected, "{:#?}", tried.0);
    Ok(())
}

/// What becomes of new entries in a directory whose ACL is inherited, and of
/// one that denies its own removal, as the folders of a home on macOS do.
#[test]
fn what_a_directory_with_such_an_acl_does_to_new_entries() -> Result<()> {
    use rustix::fs::{AtFlags, renameat, unlinkat};

    let Some(dir) = Denying::new()? else {
        return Ok(());
    };
    let mut tried = Tried(Vec::new());
    let heir = dir.path().join("heir");
    std::fs::create_dir(&heir)?;
    #[cfg(target_os = "macos")]
    tool(
        "/bin/chmod",
        &["+a", "everyone allow read,file_inherit,directory_inherit"],
        &heir,
    )?;
    #[cfg(target_os = "freebsd")]
    tool("/bin/setfacl", &["-a", "0", "u:12345:r:fd:allow"], &heir)?;
    let file = File::create(heir.join("file"))?;
    std::fs::create_dir(heir.join("sub"))?;
    let sub = File::open(heir.join("sub"))?;
    for (name, entry, directory) in [("file", &file, false), ("directory", &sub, true)] {
        let has = |entry: &File| matches!(super::acls(entry.as_fd(), directory).0, Acl::Found(..));
        tried.say(&format!("new {name}: inherits"), has(entry));
        tried.note(&format!("new {name}: take"), take(entry.as_fd()));
        tried.say(
            &format!("new {name}: gone"),
            super::acls(entry.as_fd(), directory).0 == Acl::Absent,
        );
    }

    let kept = dir.path().join("kept");
    std::fs::create_dir(&kept)?;
    deny(
        if cfg!(target_os = "macos") {
            "delete"
        } else {
            "d"
        },
        &kept,
    )?;
    let at = File::open(&kept)?;
    tried.note("in a kept directory: create", File::create(kept.join("a")));
    tried.note(
        "in a kept directory: rename",
        renameat(&at, "a", &at, "b").map_err(Into::into),
    );
    tried.say(
        "in a kept directory: the new file has no ACL",
        super::acls(File::open(kept.join("b"))?.as_fd(), false).0 == Acl::Absent,
    );
    tried.note(
        "in a kept directory: remove",
        unlinkat(&at, "b", AtFlags::empty()).map_err(Into::into),
    );
    tried.note(
        "the kept directory itself: remove",
        std::fs::remove_dir(&kept),
    );
    let expected = [
        "new file: inherits: true",
        "new file: take: ok",
        "new file: gone: true",
        "new directory: inherits: true",
        "new directory: take: ok",
        "new directory: gone: true",
        "in a kept directory: create: ok",
        "in a kept directory: rename: ok",
        "in a kept directory: the new file has no ACL: true",
        "in a kept directory: remove: ok",
        if cfg!(target_os = "macos") {
            "the kept directory itself: remove: PermissionDenied"
        } else {
            "the kept directory itself: remove: ok"
        },
    ];
    assert_eq!(tried.0, expected, "{:#?}", tried.0);
    Ok(())
}
