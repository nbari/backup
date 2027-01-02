use super::*;
use crate::cli::{actions::status::handle_to, commands, dispatch};
use std::os::unix::ffi::OsStringExt;

fn files(names: &[&str]) -> Result<Backup> {
    let backup = Backup::new(1)?;
    for name in names {
        fs::write(backup.src.join(name), b"given up")?;
    }
    Ok(backup)
}

fn check(backup: &Backup, expected: &[(i64, PathBuf)], healthy: bool) -> Result<()> {
    let db = Connection::open(backup.cfg.join("t.db"))?;
    assert_eq!(
        db.execute(
            "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM Chunks WHERE size = 8",
            []
        )?,
        usize::from(!expected.is_empty())
    );
    let now = backup.completed_at()?;
    assert_eq!(backup.status(now, None)?.ok(), healthy);
    for json in [true, false] {
        let args = ["backup", "status", "t", "--losses"];
        let matches = commands::new(backup.cfg.clone())
            .try_get_matches_from(args.into_iter().chain(json.then_some("--json")))?;
        let mut out = Vec::new();
        let result = handle_to(
            dispatch::handler(&matches)?,
            &GlobalArgs::new(&backup.cfg, false),
            now,
            &mut out,
        );
        if healthy {
            result?;
        } else {
            assert_eq!(
                exit::status(&result.err().context("unexpected success")?),
                1
            );
        }
        if json {
            let report: Value = serde_json::from_slice(&out)?;
            let rows: Vec<_> = expected
                .iter()
                .map(|(v, p)| {
                    if *v > 1 {
                        json!({"version":v, "path":escaped_path(p), "after_acceptance":true})
                    } else {
                        json!({"version":v, "path":escaped_path(p)})
                    }
                })
                .collect();
            assert_eq!(report.get("losses"), Some(&json!(rows)));
            assert_eq!(report.get("loss_count"), Some(&json!(expected.len())));
            assert_eq!(report.get("ok"), Some(&json!(healthy)));
        } else {
            let text = String::from_utf8(out)?;
            let lines: Vec<_> = text
                .lines()
                .filter(|line| line.starts_with("Given up in version "))
                .collect();
            let want: Vec<_> = expected
                .iter()
                .map(|(v, p)| {
                    format!(
                        "Given up in version {v}: {}{}",
                        escaped_path(p),
                        if *v > 1 {
                            " (affected after the acceptance)"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            assert_eq!(lines, want);
        }
    }
    Ok(())
}

#[tokio::test]
async fn no_losses_still_writes_an_empty_array() -> Result<()> {
    let backup = files(&[])?;
    fs::write(backup.src.join("safe"), b"safe")?;
    backup.run().await?;
    check(&backup, &[], true)
}

#[tokio::test]
async fn second_hard_link_keeps_its_byte_name() -> Result<()> {
    let backup = files(&["a"])?;
    let first = backup.src.join("a");
    // Only Linux file systems surely take a name that is not UTF-8.
    let name: &[u8] = if cfg!(target_os = "linux") {
        b"b\n\xff"
    } else {
        b"b\nc"
    };
    let other = backup.src.join(OsString::from_vec(name.to_vec()));
    fs::hard_link(&first, &other)?;
    backup.run().await?;
    check(&backup, &[(1, first), (1, other)], false)
}

#[tokio::test]
async fn old_only_loss_leaves_latest_healthy() -> Result<()> {
    let backup = files(&["old"])?;
    backup.run().await?;
    let old = backup.src.join("old");
    fs::remove_file(&old)?;
    fs::write(backup.src.join("new"), b"safe")?;
    backup.run().await?;
    check(&backup, &[(1, old)], true)
}

#[tokio::test]
async fn shared_chunk_lists_each_name_in_each_version() -> Result<()> {
    let backup = files(&["z", "a-"])?;
    fs::create_dir(backup.src.join("a"))?;
    fs::write(backup.src.join("a/file"), b"given up")?;
    backup.run().await?;
    fs::remove_file(backup.src.join("z"))?;
    backup.run().await?;
    let path = |name: &str| backup.src.join(name);
    check(
        &backup,
        &[
            (1, path("a-")),
            (1, path("a/file")),
            (1, path("z")),
            (2, path("a-")),
            (2, path("a/file")),
        ],
        false,
    )
}

#[tokio::test]
async fn directory_attribute_and_body_overlap_count_once() -> Result<()> {
    let backup = files(&["file"])?;
    backup.run().await?;
    Connection::open(backup.cfg.join("t.db"))?.execute_batch(
        "INSERT INTO AttributeSets (set_id,hash,data) VALUES (999, randomblob(32), x'00');
         INSERT INTO AttributeContents SELECT 999, 0, content_id FROM Entries WHERE kind='file';
         UPDATE Entries SET attrs_id=999, attrs_state=1;",
    )?;
    check(
        &backup,
        &[(1, backup.src.clone()), (1, backup.src.join("file"))],
        false,
    )
}

/// The root is a source of its own, and has no second slash before its names.
#[tokio::test]
async fn names_at_the_root_have_one_slash() -> Result<()> {
    let backup = files(&["file"])?;
    backup.run().await?;
    Connection::open(backup.cfg.join("t.db"))?.execute("UPDATE Paths SET path = x'2f'", [])?;
    check(&backup, &[(1, PathBuf::from("/file"))], false)
}

/// Without an answer on standard output the exit status is all there is; the
/// object is asked for, and comes whole.
#[tokio::test]
async fn a_quiet_list_is_only_in_the_object() -> Result<()> {
    let backup = files(&["file"])?;
    backup.run().await?;
    check(&backup, &[(1, backup.src.join("file"))], false)?;
    for json in [true, false] {
        let args = ["backup", "-q", "status", "t", "--losses"];
        let matches = commands::new(backup.cfg.clone())
            .try_get_matches_from(args.into_iter().chain(json.then_some("--json")))?;
        let mut out = Vec::new();
        let result = handle_to(
            dispatch::handler(&matches)?,
            &GlobalArgs::new(&backup.cfg, true),
            backup.completed_at()?,
            &mut out,
        );
        assert!(result.is_err());
        if json {
            let report: Value = serde_json::from_slice(&out)?;
            assert_eq!(report.get("loss_count"), Some(&json!(1)));
        } else {
            assert_eq!(String::from_utf8(out)?, "");
        }
    }
    Ok(())
}

#[tokio::test]
async fn beyond_the_sample() -> Result<()> {
    let backup = Backup::new(1)?;
    let mut expected = Vec::new();
    for i in 0..=Sample::<PathBuf>::KEPT {
        let path = backup.src.join(format!("{i:04}"));
        fs::write(&path, b"given up")?;
        expected.push((1, path));
    }
    backup.run().await?;
    check(&backup, &expected, false)
}

/// A report is of one moment: what a writer commits while the paths given up
/// are written shows in all of the next report, and in no part of this one.
#[tokio::test]
async fn an_edit_during_the_report_is_in_none_of_it() -> Result<()> {
    let backup = files(&["a"])?;
    backup.run().await?;
    let db = Connection::open(backup.cfg.join("t.db"))?;
    db.execute_batch(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1, 1 FROM Chunks WHERE size = 8;
         UPDATE Versions SET label = 'before';
         UPDATE Destinations SET size_limit = 1099511627776;",
    )?;
    let now = backup.completed_at()?;
    let mut edits = 0;
    let mut edit = |_: i64, _: &Path, _: bool| {
        edits += 1;
        db.execute_batch(
            "BEGIN IMMEDIATE;
             UPDATE Versions SET label = 'after';
             UPDATE Destinations SET size_limit = 1;
             COMMIT;",
        )?;
        Ok(())
    };
    let report = status_with_losses(&backup.cfg, "t", now, None, None, &[], Some(&mut edit))?;
    assert_eq!(edits, 1);
    let seen = |report: &Report| -> Result<(Value, Value, bool)> {
        let json: Value = serde_json::from_str(&report.json()?)?;
        let at = |path: &str| json.pointer(path).cloned().context("a field is missing");
        Ok((
            at("/history/label")?,
            at("/destinations/0/size_limit/bytes")?,
            json.get("size_limit_warnings").is_some(),
        ))
    };
    assert_eq!(
        seen(&report)?,
        (json!("before"), json!(1_099_511_627_776_u64), false)
    );
    let next = backup.status(now, None)?;
    assert_eq!(seen(&next)?, (json!("after"), json!(1), true));
    Ok(())
}
