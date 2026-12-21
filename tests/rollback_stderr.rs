use anyhow::{Context as _, Result};
use std::{fs, io::Write as _, os::unix::fs::PermissionsExt as _, process::Command};

#[test]
fn private_pager_errors_do_not_print_raw_paths() -> Result<()> {
    let home = tempfile::tempdir()?;
    // Leave room for the ancestor, configuration, private trial and its journal.
    let home = if home.path().canonicalize()?.as_os_str().len()
        + b"/ancestor\nwith\ttab/cfg".len()
        + 64
        + b"-journal".len()
        >= 512
    {
        tempfile::tempdir_in("/tmp")?
    } else {
        home
    };
    let ancestor = home.path().canonicalize()?.join("ancestor\nwith\ttab");
    fs::create_dir(&ancestor)?;
    let cfg = ancestor.join("cfg");
    fs::create_dir(&cfg)?;
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700))?;
    fs::write(cfg.join("t.db"), [7; 512])?;
    let mut journal = fs::File::create(cfg.join("t.db-journal"))?;
    journal.write_all(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7])?;
    for word in [1_u32, 0, 2, 512, 512] {
        journal.write_all(&word.to_be_bytes())?;
    }
    journal.set_len(1032)?;
    drop(journal);

    // The bundled Unix VFS accepts the longer live name but not its trial path.
    let mut long = ancestor;
    while long.as_os_str().len() < 460 {
        let width = (459 - long.as_os_str().len()).min(180);
        long.push("a".repeat(width.max(1)));
    }
    for (path, expected) in [
        (
            &cfg,
            "Cannot read page one during private rollback: SQLite error 26",
        ),
        (
            &long,
            "Cannot open private copy for first read: SQLite error 14",
        ),
    ] {
        if path == &long {
            fs::create_dir_all(long.parent().context("missing parent")?)?;
            fs::rename(&cfg, &long)?;
        }
        let out = Command::new(env!("CARGO_BIN_EXE_backup"))
            .arg("-c")
            .arg(path)
            .args(["run", "t"])
            .output()?;
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains(expected), "{stderr}");
        assert!(stderr.contains(r"ancestor\x0Awith\x09tab"), "{stderr}");
        assert!(
            !stderr.contains("ancestor\n") && !stderr.contains('\t'),
            "{stderr:?}"
        );
    }
    Ok(())
}
