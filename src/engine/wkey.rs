//! Local format 1 writer files, excluded from the backup by name and content.

use std::{
    ffi::OsStr,
    io::Read,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

#[must_use]
pub fn writer_path(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join(format!("{name}.writer"))
}

/// Use the installed writer, or replace a missing one from authorized words under its lock.
///
/// # Errors
/// Refuses a stale or damaged writer, wrong words, or a lock for another catalog.
pub fn ensure_writer<'a>(
    catalog: &'a crate::db::sqlite::SqliteCatalog,
    lock: &'a crate::engine::lock::CatalogLock,
    name: &str,
    ask: impl FnOnce() -> anyhow::Result<zeroize::Zeroizing<String>>,
) -> anyhow::Result<crate::db::sqlite::format1::Format1Writer<'a>> {
    restore_missing_writer(catalog, lock, name, ask)?;
    catalog.format1_writer(lock)
}

/// The phrase and certificate can be checked on a read-only catalog.
/// Finishing an interrupted term change, if necessary, waits for the writer.
pub(crate) fn restore_missing_writer(
    catalog: &crate::db::sqlite::SqliteCatalog,
    lock: &crate::engine::lock::CatalogLock,
    name: &str,
    ask: impl FnOnce() -> anyhow::Result<zeroize::Zeroizing<String>>,
) -> anyhow::Result<()> {
    use crate::{engine::recipients, format1::text::KeyFile};
    use anyhow::Context as _;
    let db = catalog.db_path();
    let parent = db.parent().context("Missing configuration directory")?;
    anyhow::ensure!(
        db.file_stem() == Some(OsStr::new(name)),
        "Backup name does not match catalog"
    );
    lock.ensure_covers(parent, name)?;
    let path = catalog.format1_key_path();
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            catalog.can_replace_writer()?;
            let recovered = recipients::unlock(catalog, recipients::parse_phrase(&ask()?)?, name)?
                .into_writer()?;
            KeyFile::new(recovered, None)?.save(&path)?;
        }
        Err(e) => {
            let shown = crate::utils::format::escaped_path(&path);
            return Err(e).with_context(|| format!("The writer file {shown} cannot be read"));
        }
        Ok(_) => (),
    }
    Ok(())
}

/// [`restore_missing_writer`] for a command that may need the words again
/// later: gives back how to get them, so that they are asked for once. When
/// they cannot be had, the error says which file is missing and the way out.
pub(crate) fn restored_writer<'a>(
    catalog: &crate::db::sqlite::SqliteCatalog,
    lock: &crate::engine::lock::CatalogLock,
    name: &str,
    ask: impl FnOnce() -> anyhow::Result<zeroize::Zeroizing<String>> + 'a,
) -> anyhow::Result<impl FnOnce() -> anyhow::Result<zeroize::Zeroizing<String>> + 'a> {
    use anyhow::Context as _;
    const ASKED: &str = "The recovery words were asked for already";
    let path = catalog.format1_key_path();
    let (mut ask, mut given) = (Some(ask), None);
    restore_missing_writer(catalog, lock, name, || {
        let words = ask.take().context(ASKED)?().with_context(|| missing_writer(&path))?;
        given = Some(words.clone());
        Ok(words)
    })?;
    Ok(move || match given {
        Some(words) => Ok(words),
        None => ask.context(ASKED)?(),
    })
}

fn missing_writer(path: &Path) -> String {
    format!(
        "The writer file {} is missing. Nothing is lost: run `backup run {}` at a terminal and \
         enter the recovery words to bring it back",
        crate::utils::format::escaped_path(path),
        crate::utils::format::escaped_path(Path::new(path.file_stem().unwrap_or_default())),
    )
}

/// Load the installed writer file. A refusal names the file, and tells one
/// that is missing from one with another mode or content, and from one the
/// system does not let be read, with the reason of the system.
pub(crate) fn load_writer(path: &Path) -> anyhow::Result<crate::format1::text::KeyFile> {
    use std::os::unix::fs::PermissionsExt as _;
    crate::format1::text::KeyFile::load(path).map_err(|error| {
        let shown = crate::utils::format::escaped_path(path);
        let why = match path.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => missing_writer(path),
            Ok(meta) if !meta.is_file() => {
                format!("The writer file {shown} is not a regular file")
            }
            Ok(meta) if meta.permissions().mode() & 0o7777 != 0o600 => format!(
                "The writer file {shown} has mode {:04o} instead of 0600: check who could read \
                 it, then set the mode again",
                meta.permissions().mode() & 0o7777
            ),
            _ if matches!(error, crate::format1::Error::KeyFileRead(_)) => {
                format!("The writer file {shown} cannot be read")
            }
            _ => format!(
                "The writer file {shown} is damaged: move it away, and the next run at a \
                 terminal makes it again from the recovery words"
            ),
        };
        anyhow::Error::from(error).context(why)
    })
}

pub(super) fn is_local_key_name(name: &OsStr) -> bool {
    name.as_bytes().ends_with(b".writer")
}

/// Read only the writer prefix, reusing any bytes already read by the walk.
pub(super) fn source_prefix(mut input: impl Read, prefix: &mut Vec<u8>) -> std::io::Result<bool> {
    let writer = crate::format1::text::WRITER_PREFIX.as_bytes();
    if prefix.len() < writer.len() {
        let remaining = (writer.len() - prefix.len()) as u64;
        input.by_ref().take(remaining).read_to_end(prefix)?;
    }
    Ok(prefix.starts_with(writer))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{
        db::sqlite::SqliteCatalog,
        engine::{
            create::{CreateBackupRequest, created},
            lock::CatalogLock,
            testing::temp_config,
        },
        format1::text::KeyFile,
    };
    use anyhow::{Context as _, Result, anyhow};
    use std::{
        fs,
        os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    };

    fn backup() -> Result<(tempfile::TempDir, SqliteCatalog, CatalogLock)> {
        let dir = temp_config()?;
        let result = created(CreateBackupRequest {
            name: "t".into(),
            config_dir: dir.path().to_owned(),
            directories: vec![],
            files: vec![],
            destinations: vec![],
            retention: vec![],
        })?;
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
        Ok((dir, SqliteCatalog::open(&result.db_path)?, lock))
    }

    #[test]
    fn only_the_certified_writer_for_this_backup_opens() -> Result<()> {
        let (first, a, lock) = backup()?;
        let (_other, b, _lock) = backup()?;
        let read = || ensure_writer(&a, &lock, "t", || Err(anyhow!("unexpected prompt"))).map(drop);
        read()?;
        fs::copy(b.format1_key_path(), a.format1_key_path())?;
        assert!(read().is_err());
        assert!(first.path().join("t.writer").is_file());
        Ok(())
    }

    #[test]
    fn a_damaged_writer_is_not_a_request_for_words() -> Result<()> {
        let (_dir, catalog, lock) = backup()?;
        let path = catalog.format1_key_path();
        fs::write(&path, b"incomplete writer")?;
        let mut asked = false;
        assert!(
            ensure_writer(&catalog, &lock, "t", || {
                asked = true;
                Err(anyhow!("unexpected prompt"))
            })
            .is_err()
        );
        assert!(!asked);
        assert_eq!(fs::read(path)?, b"incomplete writer");
        Ok(())
    }

    /// What the system refuses to read is not damaged, and nothing tells to
    /// move it away: the reason of the system is told instead.
    #[test]
    fn an_unreadable_writer_is_not_a_damaged_one() -> Result<()> {
        let told = |path: &Path| -> Result<String> {
            let error = load_writer(path).err().context("read it")?;
            Ok(format!("{error:#}"))
        };
        let (dir, catalog, _lock) = backup()?;
        let no_directory = dir.path().join("file");
        fs::write(&no_directory, b"")?;
        let mut cases = vec![(no_directory.join("t.writer"), libc::ENOTDIR)];
        // A private regular file of this process that gives an I/O error.
        if cfg!(target_os = "linux") {
            cases.push((PathBuf::from("/proc/self/mem"), libc::EIO));
        }
        for (path, code) in cases {
            let reason = std::io::Error::from_raw_os_error(code).to_string();
            let said = told(&path)?;
            assert!(
                said.contains("cannot be read") && said.contains(&reason),
                "{said}"
            );
            assert!(
                !said.contains("damaged") && !said.contains("move it away"),
                "{said}"
            );
        }
        let path = catalog.format1_key_path();
        fs::write(&path, b"incomplete writer")?;
        let said = told(&path)?;
        assert!(
            said.contains("is damaged: move it away") && !said.contains("cannot be read"),
            "{said}"
        );
        Ok(())
    }

    #[test]
    fn a_writer_is_replaced_whole() -> Result<()> {
        let (dir, catalog, _lock) = backup()?;
        let path = catalog.format1_key_path();
        let writer = KeyFile::load(&path)?;
        let other = dir.path().join("linked");
        fs::hard_link(&path, &other)?;
        let old = fs::read(&other)?;
        writer.save(&path)?;
        assert_ne!(fs::metadata(&other)?.ino(), fs::metadata(&path)?.ino());
        assert!(fs::read(other)? == old);
        assert!(fs::read(path)? == old);
        Ok(())
    }

    #[test]
    fn a_writer_is_a_private_regular_file() -> Result<()> {
        let (dir, catalog, _lock) = backup()?;
        let path = catalog.format1_key_path();
        for mode in [0o644, 0o610] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            assert!(KeyFile::load(&path).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        KeyFile::load(&path)?;
        let copy = dir.path().join("copy");
        fs::rename(&path, &copy)?;
        for target in [copy, dir.path().join("missing")] {
            std::os::unix::fs::symlink(target, &path)?;
            assert!(KeyFile::load(&path).is_err());
            fs::remove_file(&path)?;
        }
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()?
                .success()
        );
        assert!(KeyFile::load(&path).is_err());
        Ok(())
    }

    #[test]
    fn a_foreign_temporary_writer_stays_in_place() -> Result<()> {
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let (_dir, catalog, _lock) = backup()?;
        let path = catalog.format1_key_path();
        let file = KeyFile::load(&path)?;
        let tmp = KeyFile::temporary_path(&path)?;
        fs::write(&tmp, b"foreign")?;
        rustix::fs::chown(&tmp, Some(rustix::fs::Uid::from_raw(65534)), None)?;
        assert!(file.save(&path).is_err());
        assert_eq!(fs::read(tmp)?, b"foreign");
        Ok(())
    }

    #[test]
    fn a_stopped_writer_save_is_replaced_on_retry() -> Result<()> {
        let (_dir, catalog, _lock) = backup()?;
        let path = catalog.format1_key_path();
        let file = KeyFile::load(&path)?;
        let tmp = KeyFile::temporary_path(&path)?;
        fs::write(&tmp, b"half a credential")?;
        file.save(&path)?;
        assert!(!tmp.try_exists()?);
        assert!(
            file.to_text()?
                .expose()
                .eq(KeyFile::load(&path)?.to_text()?.expose())
        );
        Ok(())
    }

    #[test]
    fn writer_unlock_accepts_only_the_catalog_name() -> Result<()> {
        let (_dir, catalog, lock) = backup()?;
        let path = catalog.format1_key_path();
        let before = fs::read(&path)?;
        for name in ["./t", "../t", "t/u", "", ".t"] {
            let err = ensure_writer(&catalog, &lock, name, || Err(anyhow!("should not ask")))
                .err()
                .context("invalid name accepted")?;
            assert!(!err.to_string().contains("should not ask"));
        }
        assert!(fs::read(path)? == before);
        Ok(())
    }

    #[test]
    fn only_writer_names_are_left_out() {
        for name in ["a.writer", ".a.tmp.writer"] {
            assert!(is_local_key_name(OsStr::new(name)));
        }
        for name in ["a.writer.txt", "a", "writer"] {
            assert!(!is_local_key_name(OsStr::new(name)));
        }
    }
}
