use super::*;
use crate::engine::run::packs::testing::SourceMidread;
use std::{io::Write, sync::atomic::AtomicBool};

const LARGE_LOG: usize = 40 << 20;

fn append(path: &Path) -> std::io::Result<()> {
    fs::OpenOptions::new()
        .append(true)
        .open(path)?
        .write_all(b"new log entry\n")
}

async fn growing_log(size: usize, append_in_wait: bool) -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("log");
    fs::write(&path, vec![b'a'; size])?;
    let reads = Arc::new(AtomicUsize::new(0));
    let rounds = Arc::new(AtomicUsize::new(0));
    let report = HOOKS
        .scope(
            Hooks {
                source_midread: Some(Arc::new({
                    let reads = reads.clone();
                    move |path| {
                        reads.fetch_add(1, Ordering::Relaxed);
                        append(path)
                    }
                })),
                retry_round: Some(Arc::new({
                    let path = path.clone();
                    let rounds = rounds.clone();
                    move |_, _, _| {
                        if rounds.fetch_add(1, Ordering::Relaxed) == 0 && append_in_wait {
                            assert!(append(&path).is_ok());
                        }
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    let large = size == LARGE_LOG;
    assert_eq!(rounds.load(Ordering::Relaxed), if large { 0 } else { 2 });
    assert_eq!(
        reads.load(Ordering::Relaxed),
        if large {
            1
        } else if append_in_wait {
            2
        } else {
            3
        }
    );
    let restored = backup.restored(report.version, &path).await?;
    assert!(restored.len() >= size);
    assert!(fs::read(&path)?.starts_with(&restored));
    let health = backup.status()?;
    assert!(health.ok(), "{:?}", health.reasons);
    assert_eq!(report.torn_files, 0);
    let racy: bool = backup
        .raw()?
        .query_row("SELECT racy FROM StatCache", [], |row| row.get(0))?;
    assert!(racy);
    if large {
        assert_eq!(count(&backup.raw()?, "Contents")?, 1);
    }
    Ok(())
}

#[tokio::test]
async fn live_files_small_log_appended_to_during_every_read() -> Result<()> {
    growing_log(64, false).await
}

#[tokio::test]
async fn live_files_small_log_appended_to_during_the_wait() -> Result<()> {
    growing_log(64, true).await
}

#[tokio::test]
async fn live_files_large_log_appended_to_during_the_read() -> Result<()> {
    growing_log(LARGE_LOG, false).await
}

#[tokio::test]
async fn live_files_rewrites_stay_torn() -> Result<()> {
    for change in ["overwrite", "truncate", "rewrite and append"] {
        let backup = PackBackup::new(1)?;
        let path = backup.source()?.join("file");
        fs::write(&path, b"abcdefgh")?;
        let generation = AtomicUsize::new(0);
        let report = HOOKS
            .scope(
                Hooks {
                    source_midread: (change == "overwrite").then(|| {
                        let generation = AtomicUsize::new(0);
                        let write: SourceMidread = Arc::new(move |path| {
                            let n = generation.fetch_add(1, Ordering::Relaxed);
                            let byte = if n % 2 == 0 { b'X' } else { b'Y' };
                            fs::write(path, [byte; 8])
                        });
                        write
                    }),
                    source_read: Some(Arc::new(move |path| {
                        if change == "overwrite" {
                            return Ok(());
                        }
                        let generation = generation.fetch_add(1, Ordering::Relaxed);
                        let first = if generation % 2 == 0 { b'X' } else { b'Y' };
                        let file = fs::OpenOptions::new().write(true).open(path)?;
                        match change {
                            "truncate" => {
                                file.set_len(0)?;
                                file.write_all_at(&[first; 4], 0)?;
                            }
                            _ => file.write_all_at(&[first], 0)?,
                        }
                        if change == "rewrite and append" {
                            append(path)?;
                        }
                        Ok(())
                    })),
                    ..Hooks::default()
                },
                backup.run(),
            )
            .await?;
        assert_eq!(
            report.torn_paths.as_slice(),
            std::slice::from_ref(&path),
            "{change}"
        );
        assert!(!backup.status()?.ok(), "{change}");
        let expected = if change == "overwrite" {
            b"abcdXXXX"
        } else {
            b"abcdefgh"
        };
        assert_eq!(backup.restored(report.version, &path).await?, expected);
    }
    Ok(())
}

#[tokio::test]
async fn live_files_repeated_rename_saves_keep_the_whole_first_reading() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    let staged = backup.root.path().join("editor-temp");
    fs::write(&path, b"first draft")?;
    let original = fs::File::open(&path)?;
    let replace = move |path: &Path, text: &[u8]| -> Result<()> {
        fs::write(&staged, text)?;
        Ok(fs::rename(&staged, path)?)
    };
    let reads = Arc::new(AtomicUsize::new(0));
    let report = HOOKS
        .scope(
            Hooks {
                after_first_scan: Some(Arc::new({
                    let path = path.clone();
                    let replace = replace.clone();
                    move || replace(&path, b"editor save")
                })),
                source_read: Some(Arc::new({
                    let reads = reads.clone();
                    move |path| {
                        if reads.fetch_add(1, Ordering::Relaxed) != 0 {
                            replace(path, b"later draft")?;
                        }
                        Ok(())
                    }
                })),
                same_source_tick: Some(Arc::new({
                    let reads = reads.clone();
                    move |_| reads.load(Ordering::Relaxed) == 1
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!(original.metadata()?.nlink(), 0);
    assert_eq!(reads.load(Ordering::Relaxed), 3);
    assert_eq!(
        backup.restored(report.version, &path).await?,
        b"first draft"
    );
    let health = backup.status()?;
    assert!(health.ok(), "{:?}", health.reasons);
    assert_eq!(report.torn_files, 0);
    Ok(())
}

async fn rename_save_reusing_inode(torn: bool) -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let path = source.join("file");
    let staged = source.join("editor-temp");
    let first = b"first draft";
    fs::write(&path, first)?;
    let original = fs::metadata(&path)?;
    let Ok(born) = original.created() else {
        eprintln!("Skipping inode reuse test: filesystem does not report birth time");
        return Ok(());
    };
    let reused = Arc::new(AtomicBool::new(false));
    let report = HOOKS
        .scope(
            Hooks {
                // A whole reread costs one more byte than a prefix check.
                retry_bytes: Some(first.len() as u64),
                same_source_tick: Some(Arc::new(|_| true)),
                source_read: torn.then(|| Arc::new(|path: &Path| Ok(append(path)?)) as _),
                after_first_scan: Some(Arc::new({
                    let path = path.clone();
                    let reused = reused.clone();
                    move || {
                        fs::write(&staged, b"editor save")?;
                        fs::rename(&staged, &path)?;
                        // Matching bytes on the replacement must not clear a torn read.
                        let replacement = if torn { first } else { b"later draft" };
                        for _ in 0..4096 {
                            fs::write(&staged, replacement)?;
                            let candidate = fs::metadata(&staged)?;
                            if candidate.ino() == original.ino() && candidate.created()? > born {
                                fs::rename(&staged, &path)?;
                                reused.store(true, Ordering::Relaxed);
                                return Ok(());
                            }
                            fs::remove_file(&staged)?;
                        }
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    if !reused.load(Ordering::Relaxed) {
        eprintln!("Skipping inode reuse test: no reuse with a later birth time in 4096 attempts");
        return Ok(());
    }
    assert_eq!(report.torn_files, usize::from(torn));
    assert_eq!(backup.status()?.ok(), !torn);
    assert_eq!(backup.restored(report.version, &path).await?, first);
    let racy: bool = backup
        .raw()?
        .query_row("SELECT racy FROM StatCache", [], |row| row.get(0))?;
    assert!(racy);
    Ok(())
}

#[tokio::test]
async fn live_files_rename_save_reusing_inode_keeps_whole_reading() -> Result<()> {
    Box::pin(rename_save_reusing_inode(false)).await
}

#[tokio::test]
async fn live_files_rename_save_reusing_inode_keeps_torn_reading_marked() -> Result<()> {
    Box::pin(rename_save_reusing_inode(true)).await
}

#[tokio::test]
async fn live_files_one_large_log_does_not_take_the_budget_from_small_logs() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let large = source.join("a-large");
    fs::write(&large, vec![b'a'; LARGE_LOG])?;
    for n in 0..10 {
        fs::write(source.join(format!("small-{n}")), b"original small log\n")?;
    }
    let report = HOOKS
        .scope(
            Hooks {
                retry_bytes: Some(LARGE_LOG as u64 + b"new log entry\n".len() as u64),
                source_midread: Some(Arc::new(append)),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!(report.read_files, 11);
    assert_eq!(report.torn_paths.as_slice(), std::slice::from_ref(&large));
    assert!(fs::read_to_string(&report.skipped_files_log)?.contains(&escaped_path(&large)));
    Ok(())
}

#[tokio::test]
async fn live_files_checked_prefixes_are_not_hard_link_proofs() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let log = source.join("log");
    let alias = source.join("alias");
    fs::write(&log, b"original log\n")?;
    fs::hard_link(&log, &alias)?;
    let report = HOOKS
        .scope(
            Hooks {
                scan_workers: Some(1),
                source_midread: Some(Arc::new(append)),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!((report.read_files, report.torn_files), (2, 0));
    let first = backup.restored(report.version, &log).await?;
    let second = backup.restored(report.version, &alias).await?;
    let current = fs::read(&log)?;
    assert!(current.starts_with(&first) && current.starts_with(&second));
    assert_ne!(first.len(), second.len());
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.starts_with("Hard-link names have different readings for 1 "))
    );
    Ok(())
}
