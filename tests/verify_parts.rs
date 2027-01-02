#[path = "common/secret.rs"]
mod secret;

use anyhow::{Context, Result, ensure};
use backup::storage::PackHash;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn command(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_backup"));
    command.arg("-c").arg(config);
    command
}

fn check_output(output: &Output, status: i32) -> Result<String> {
    ensure!(
        output.status.code() == Some(status),
        "expected status {status}, got {}",
        secret::shown(output)
    );
    Ok(String::from_utf8(output.stdout.clone())?)
}

fn only_entry(directory: &Path) -> Result<PathBuf> {
    let mut entries = fs::read_dir(directory)?;
    let entry = entries.next().context("expected one entry")??;
    ensure!(entries.next().is_none(), "expected only one entry");
    Ok(entry.path())
}

fn only_object(namespace: &Path, family: &str) -> Result<PathBuf> {
    only_entry(&only_entry(&namespace.join(family))?)
}

fn backup(config: &Path, source: &Path, [one, two]: &[PathBuf; 2]) -> Result<()> {
    fs::write(source, b"a pack to check")?;
    check_output(
        &command(config)
            .args(["new", "t", "-f"])
            .arg(source)
            .arg("--to")
            .arg(one)
            .arg("--to")
            .arg(two)
            .output()?,
        0,
    )?;
    check_output(&command(config).args(["run", "t"]).output()?, 0)?;
    Ok(())
}

fn a_catalog_piece(namespace: &Path) -> Result<PathBuf> {
    let shard = fs::read_dir(namespace.join("catalog-pieces"))?
        .next()
        .context("piece shard")??;
    Ok(fs::read_dir(shard.path())?
        .next()
        .context("catalog piece")??
        .path())
}

#[test]
fn a_part_checks_both_destinations_and_leaves_records_in_place() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("config");
    let source = fixture.path().join("source");
    let disks = [fixture.path().join("one"), fixture.path().join("two")];
    backup(&config, &source, &disks)?;

    let [one, two] = &disks;
    let namespaces = [only_entry(one)?, only_entry(two)?];
    let [one, two] = &namespaces;
    let first_pack = only_object(one, "packs")?;
    let second_pack = only_object(two, "packs")?;
    assert_eq!(first_pack.file_name(), second_pack.file_name());
    let pack = first_pack
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(PackHash::from_name)
        .context("pack name")?;
    // With two parts, the low bit of the first eight bytes decides. It is
    // computed here without the program's own rule.
    let owner = 1 + (pack.as_bytes().get(7).context("pack hash byte")? & 1);
    let other = 3 - owner;
    let intact = fs::read(&first_pack)?;
    assert_eq!(fs::read(&second_pack)?, intact);
    let verify = |args: &[&str]| command(&config).args(["verify", "t"]).args(args).output();
    let part = |number, quiet| {
        let mut command = command(&config);
        if quiet {
            command.arg("-q");
        }
        command
            .args(["verify", "t", "--deep", "--part"])
            .arg(format!("{number}/2"))
            .output()
    };
    let full = || verify(&["--deep"]);
    let one_of_one = || verify(&["--deep", "--part", "1/1"]);
    let catalog = fs::read(config.join("t.db"))?;

    let bytes = intact.len() * 2;
    let reads = check_output(&part(owner, false)?, 0)?;
    assert!(reads.contains(&format!("Deep check part {owner}/2 of \"t\".")));
    assert!(reads.contains(&format!(
        "Read 2 of the recorded pack copies in full ({bytes} bytes)."
    )));
    assert!(reads.contains("Checked 0 of the recorded pack copies by size alone (0 bytes)."));
    let sizes = check_output(&part(other, false)?, 0)?;
    assert!(sizes.contains("Read 0 of the recorded pack copies in full (0 bytes)."));
    assert!(sizes.contains(&format!(
        "Checked 2 of the recorded pack copies by size alone ({bytes} bytes)."
    )));
    assert!(reads.contains("It did not read all packs of the other parts in full."));
    assert!(sizes.contains("It did not read all packs of the other parts in full."));
    assert_eq!(check_output(&one_of_one()?, 0)?, check_output(&full()?, 0)?);

    let mut flipped = intact.clone();
    *flipped.last_mut().context("empty pack")? ^= 1;
    fs::write(&first_pack, &flipped)?;
    fs::write(&second_pack, &flipped)?;
    check_output(&verify(&[])?, 0)?;
    check_output(&part(other, false)?, 0)?;
    let damaged = check_output(&part(owner, false)?, 1)?;
    assert!(damaged.contains("Gone or damaged pack copies: 2."));
    assert!(damaged.contains(&format!(
        "Read 2 of the recorded pack copies in full ({bytes} bytes)."
    )));
    let quiet = part(owner, true)?;
    assert_eq!(check_output(&quiet, 1)?, "");
    assert!(
        String::from_utf8(quiet.stderr)?.contains("2 recorded pack copy(ies) are gone or damaged")
    );
    assert_eq!(check_output(&part(other, true)?, 0)?, "");
    let whole = full()?;
    let equivalent = one_of_one()?;
    assert_eq!(check_output(&equivalent, 1)?, check_output(&whole, 1)?);
    assert_eq!(equivalent.stderr, whole.stderr);
    assert_eq!(fs::read(&first_pack)?, flipped);
    assert_eq!(fs::read(&second_pack)?, flipped);

    fs::write(&second_pack, &intact)?;
    fs::write(&first_pack, b"x")?;
    for number in [1, 2] {
        let report = check_output(&part(number, false)?, 1)?;
        assert!(report.contains("Gone or damaged pack copies: 1."));
        assert!(report.contains("(damaged)"));
    }
    fs::remove_file(&first_pack)?;
    for number in [1, 2] {
        let report = check_output(&part(number, false)?, 1)?;
        assert!(report.contains("Gone or damaged pack copies: 1."));
        assert!(report.contains("(gone)"));
    }
    fs::write(&first_pack, &intact)?;

    let piece = a_catalog_piece(one)?;
    let mut bytes = fs::read(&piece)?;
    *bytes.last_mut().context("empty catalog piece")? ^= 1;
    fs::write(&piece, bytes)?;
    check_output(&verify(&[])?, 0)?;
    for number in [1, 2] {
        let report = check_output(&part(number, false)?, 1)?;
        assert!(report.contains("catalog piece"), "{report}");
    }
    assert_eq!(fs::read(config.join("t.db"))?, catalog);
    Ok(())
}

#[test]
fn verify_part_rejects_invalid_command_lines_with_status_two() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    for (args, message) in [
        (&["--part", "1/2"][..], "--deep"),
        (&["--deep", "--part", "2/1"], "1 <= K <= N <= 1000"),
        (&["--deep", "--part", "1/2", "--repair"], "--repair"),
        (&["--deep", "--part", "1/2", "--protection"], "--protection"),
    ] {
        let output = command(fixture.path())
            .args(["verify", "t"])
            .args(args)
            .output()?;
        assert_eq!(check_output(&output, 2)?, "");
        assert!(String::from_utf8(output.stderr)?.contains(message));
    }
    Ok(())
}

/// One run reads the packs of its part in full and looks at the others.
#[test]
fn a_part_reads_its_own_packs_and_looks_at_the_others() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let config = fixture.path().join("config");
    let source = fixture.path().join("source");
    let disks = [fixture.path().join("one"), fixture.path().join("two")];
    backup(&config, &source, &disks)?;

    let [one, _] = &disks;
    let packs = || -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
        let (mut first, mut second) = (Vec::new(), Vec::new());
        for slot in fs::read_dir(only_entry(one)?.join("packs"))? {
            for pack in fs::read_dir(slot?.path())? {
                let path = pack?.path();
                let hash = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(PackHash::from_name)
                    .context("pack name")?;
                if hash.as_bytes().get(7).context("pack hash byte")? & 1 == 0 {
                    first.push(path);
                } else {
                    second.push(path);
                }
            }
        }
        Ok((first, second))
    };
    // The names are random: store versions until both parts own a pack.
    for version in 0..64 {
        let (first, second) = packs()?;
        if !first.is_empty() && !second.is_empty() {
            break;
        }
        fs::write(&source, format!("version {version}"))?;
        check_output(&command(&config).args(["run", "t"]).output()?, 0)?;
    }
    let (first, second) = packs()?;

    for (own, others, number) in [(&first, &second, 1), (&second, &first, 2)] {
        let verify = || {
            command(&config)
                .args(["verify", "t", "--deep", "--part"])
                .arg(format!("{number}/2"))
                .output()
        };
        let report = check_output(&verify()?, 0)?;
        assert!(report.contains(&format!(
            "Read {} of the recorded pack copies in full",
            own.len() * 2
        )));
        assert!(report.contains(&format!(
            "Checked {} of the recorded pack copies by size alone",
            others.len() * 2
        )));
        for (path, status) in [
            (own.first().context("own pack")?, 1),
            (others.first().context("other pack")?, 0),
        ] {
            let intact = fs::read(path)?;
            let mut flipped = intact.clone();
            *flipped.last_mut().context("empty pack")? ^= 1;
            fs::write(path, &flipped)?;
            check_output(&verify()?, status)?;
            fs::write(path, &intact)?;
        }
    }
    Ok(())
}

#[test]
fn the_catalog_checks_after_new_edit_run_repair_and_prune() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().canonicalize()?;
    let config = root.join("config");
    let source = root.join("source");
    let added = root.join("added");
    let disk = root.join("disk");
    fs::write(&source, b"the original file")?;
    fs::write(&added, b"an explicit file")?;
    let check = || -> Result<()> {
        check_output(&command(&config).args(["verify", "t"]).output()?, 0)?;
        Ok(())
    };
    check_output(
        &command(&config)
            .args(["new", "t", "-f"])
            .arg(&source)
            .arg("--to")
            .arg(&disk)
            .output()?,
        0,
    )?;
    check()?;
    check_output(&command(&config).args(["run", "t"]).output()?, 0)?;
    check()?;
    check_output(
        &command(&config)
            .args(["edit", "t", "-f"])
            .arg(&added)
            .output()?,
        0,
    )?;
    check()?;
    check_output(&command(&config).args(["run", "t"]).output()?, 0)?;
    check()?;
    check_output(
        &command(&config)
            .args(["verify", "t", "--deep", "--repair"])
            .output()?,
        0,
    )?;
    check()?;
    check_output(
        &command(&config)
            .args(["prune", "t", "--keep-last", "1", "--yes"])
            .output()?,
        0,
    )?;
    check()
}
