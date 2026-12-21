use super::*;
use crate::db::sqlite::migrate::formats;
use std::{cell::Cell, io, os::unix::fs::MetadataExt as _};

thread_local! {
    static FAULT: Cell<&'static str> = const { Cell::new("") };
    static JOURNAL_FAULT: Cell<Option<&'static str>> = const { Cell::new(None) };
}

pub(in crate::db::sqlite::migrate::rollback) fn begin_journal() {
    if let Some(point) = JOURNAL_FAULT.take() {
        FAULT.set(point);
    }
}

pub(in crate::db::sqlite::migrate::rollback) fn fault(point: &str) -> io::Result<()> {
    match FAULT.get() {
        "space" if point == "write" => Err(io::Error::from_raw_os_error(libc::ENOSPC)),
        "quota" if point == "write" => Err(io::Error::from_raw_os_error(libc::EDQUOT)),
        f if f == point => Err(io::Error::other(format!("injected {point} error"))),
        _ => Ok(()),
    }
}

pub(in crate::db::sqlite::migrate::rollback) fn source(file: &File) -> impl io::Read + '_ {
    struct Source<'a>(&'a File, bool);
    impl io::Read for Source<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            fault("read")?;
            if FAULT.get() == "short" {
                if self.1 {
                    return Ok(0);
                }
                self.1 = true;
                return self.0.take(1).read(buf);
            }
            let n = self.0.read(buf)?;
            if n == 0
                && FAULT.get() == "growth"
                && let Some(byte) = buf.first_mut()
            {
                *byte = 42;
                return Ok(1);
            }
            Ok(n)
        }
    }
    Source(file, false)
}

pub(in crate::db::sqlite::migrate::rollback) fn sink(file: &mut File) -> impl io::Write + '_ {
    struct Sink<'a>(&'a mut File);
    impl io::Write for Sink<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            fault("write")?;
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    Sink(file)
}

type Image = (Vec<u8>, u32, u32, u32);
fn contents(pair: &Pair) -> Result<Vec<Image>> {
    [MAIN, JOURNAL]
        .into_iter()
        .map(|name| {
            let path = pair.path(name);
            let m = fs::metadata(&path)?;
            Ok((fs::read(path)?, m.uid(), m.gid(), m.mode()))
        })
        .collect()
}

#[test]
fn copy_faults_refuse_cleanly_before_playback() -> Result<()> {
    let pair = Pair::new()?;
    let before = contents(&pair)?;
    let count = fs::read_dir(pair.home.path())?.count();
    for (point, expected) in [
        ("read", "injected read"),
        ("short", "Short copy"),
        ("growth", "Unexpected growth"),
        ("write", "injected write"),
        ("space", "No space"),
        ("quota", "quota"),
        ("sync", "injected sync"),
        ("close", "injected close"),
        ("metadata", "changed during rollback checks"),
    ] {
        for file in [MAIN, JOURNAL] {
            let inputs = inspect(&pair.path(MAIN), &pair.directory)?;
            if point == "metadata" {
                let input = if file == MAIN {
                    &inputs.main
                } else {
                    &inputs.journal
                };
                input.file.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
            }
            if file == JOURNAL {
                JOURNAL_FAULT.set(Some(point));
            } else {
                FAULT.set(point);
            }
            let result = inputs.on_copy(pair.home.path(), &pair.directory, |_| Ok(()));
            FAULT.set("");
            let err = refusal(result).with_context(|| format!("accepted {point}"))?;
            let message = format!("{err:#}");
            assert!(message.contains(expected), "{point}: {message}");
            assert!(
                message.contains("input bytes") && message.contains("bytes available"),
                "{message}"
            );
            if point != "metadata" {
                let name = if point == "close" {
                    file.replace("t.db", "x.db")
                } else {
                    file.to_owned()
                };
                assert!(message.contains(&name), "wrong stream: {message}");
            }
            assert_eq!(fs::read_dir(pair.home.path())?.count(), count);
            assert_eq!(contents(&pair)?, before);
        }
    }
    Ok(())
}

#[test]
fn private_copy_is_independent_exact_and_beside_live_pair() -> Result<()> {
    let pair = Pair::new()?;
    pair.header(1, 2, 512, 512, 1057)?;
    let count = fs::read_dir(pair.home.path())?.count();
    let inputs = inspect(&pair.path(MAIN), &pair.directory)?;
    inputs.on_copy(pair.home.path(), &pair.directory, |path| {
        let dir = path.parent().context("missing trial directory")?;
        assert_eq!(
            dir.parent(),
            Some(pair.home.path().canonicalize()?.as_path())
        );
        let d = fs::metadata(dir)?;
        assert_eq!(d.mode() & 0o777, 0o700);
        assert_eq!(d.dev(), fs::metadata(pair.home.path())?.dev());
        for (source, target) in [(MAIN, path.to_owned()), (JOURNAL, dir.join("x.db-journal"))] {
            let m = fs::metadata(&target)?;
            assert_eq!(m.mode() & 0o777, 0o600);
            assert_eq!(m.uid(), rustix::process::geteuid().as_raw());
            assert_eq!((m.dev(), m.nlink()), (d.dev(), 1));
            assert_ne!(m.ino(), fs::metadata(pair.path(source))?.ino());
            assert_eq!(fs::read(target)?, fs::read(pair.path(source))?);
        }
        Ok(())
    })?;
    assert_eq!(fs::read_dir(pair.home.path())?.count(), count);
    Ok(())
}

#[test]
fn unexpected_entry_is_reported_not_removed() -> Result<()> {
    let pair = Pair::new()?;
    let inputs = inspect(&pair.path(MAIN), &pair.directory)?;
    let mut remnant = None;
    FAULT.set("unlink-main");
    let result = inputs.on_copy(pair.home.path(), &pair.directory, |path| {
        let dir = path.parent().context("missing directory")?;
        fs::write(dir.join("unexpected"), b"untouched")?;
        remnant = Some(dir.to_owned());
        anyhow::bail!("failed trial")
    });
    FAULT.set("");
    let error = refusal(result as Result<((), PathBuf, String)>)?;
    let remnant = remnant.context("no private trial")?;
    let msg = format!("{error:#}");
    assert!(
        msg.contains(&crate::utils::format::escaped_path(&remnant)) && msg.contains("failed trial"),
        "{msg}"
    );
    assert_eq!(fs::read(remnant.join("unexpected"))?, b"untouched");
    assert!(
        !remnant.join("x.db-journal").try_exists()?,
        "journal was not removed"
    );
    assert!(remnant.join("x.db").is_file());
    for reason in [
        "injected unlink-main",
        "Cannot remove x.db",
        "Cannot remove private directory",
        "unexpected",
    ] {
        assert!(msg.contains(reason), "{msg}");
    }
    assert_eq!(fs::read_dir(remnant)?.count(), 2);
    Ok(())
}

#[test]
fn private_pager_checks_fetch_and_close_errors() -> Result<()> {
    let pair = Pair::new()?;
    let before = contents(&pair)?;
    for (point, expected) in [
        (
            "",
            "Cannot read page one during private rollback: SQLite error 26",
        ),
        ("pager-close", "injected pager-close"),
    ] {
        let inputs = inspect(&pair.path(MAIN), &pair.directory)?;
        FAULT.set(point);
        let result = inputs.trial(pair.home.path(), &pair.directory, formats());
        FAULT.set("");
        refused(result, expected)?;
        assert_eq!(contents(&pair)?, before);
    }
    Ok(())
}

#[test]
fn closes_after_a_successful_private_fetch() -> Result<()> {
    let pair = Pair::new()?;
    let clean = pair.path("seed");
    let db = rusqlite::Connection::open(&clean)?;
    db.execute_batch("PRAGMA page_size=512")?;
    db.pragma_update(None, "application_id", crate::db::sqlite::APPLICATION_ID)?;
    db.pragma_update(None, "user_version", formats().current)?;
    db.close().map_err(|(_, e)| e)?;
    fs::rename(clean, pair.path(MAIN))?;
    pair.header(1, 1, 512, 512, 1032)?;
    let run = || {
        inspect(&pair.path(MAIN), &pair.directory)?.trial(
            pair.home.path(),
            &pair.directory,
            formats(),
        )
    };
    let (format, _, space) = run()?;
    assert_eq!(format, formats().current);
    for (point, expected) in [
        ("pager-close", "injected pager-close"),
        ("input-close", "Cannot close inspected catalog"),
    ] {
        FAULT.set(point);
        let result = run();
        FAULT.set("");
        let err = refusal(result)?;
        let message = format!("{err:#}");
        assert!(message.contains(expected), "{message}");
        assert!(
            message.contains(
                space
                    .split_once(" bytes for both files")
                    .context("missing space estimate")?
                    .0
            ) && message.contains("bytes available"),
            "{message}"
        );
    }
    Ok(())
}

#[test]
fn clean_marked_private_database_is_not_authority() -> Result<()> {
    let pair = Pair::new()?;
    let path = pair.home.path().canonicalize()?.join("clean.db");
    crate::db::sqlite::create_metadata_schema(&path)?;
    refused(
        super::super::trial::recovered_format(&path, formats()),
        "not SQLite error 776",
    )
}
