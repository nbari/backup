use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::export::{ExportRequest, Exported, Sealed, Sealing, export},
    utils::format::escaped_path,
};
use anyhow::Result;
use std::{io::Write, path::Path};

/// Handle the export action.
///
/// # Errors
/// Returns an error if the export cannot be made, or the key made for it
/// cannot be given (then the engine removes the export: nothing could open
/// it).
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    handle_with(
        action,
        globals,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )
}

/// [`handle`], with standard output and standard error given. The key made
/// for an export is the one line of standard output, also with `-q`: it is
/// what opens the export. The summary and the warning go to standard error.
fn handle_with(
    action: Action,
    globals: &GlobalArgs,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    let Action::Export {
        name,
        file,
        version,
        plain,
        key_file,
        temp_dir,
    } = action
    else {
        return Ok(());
    };
    let sealing = match (plain, key_file) {
        (true, _) => Sealing::Plain,
        (false, Some(path)) => Sealing::KeyFile(path),
        (false, None) => Sealing::FreshKey,
    };
    let exported = export(
        &ExportRequest {
            config_dir: globals.home.clone(),
            name: name.clone(),
            version,
            file: file.clone(),
            sealing,
            temp_dir,
            made_at: jiff::Timestamp::now().as_second(),
        },
        |key| {
            writeln!(out, "{}", key.text())?;
            out.flush()?;
            Ok(())
        },
    )?;
    if !globals.quiet {
        // Notices: the export is written whether or not they can be.
        let _ = tell(err, &name, &file, &exported);
    }
    Ok(())
}

/// What an export says on standard error: what was written, and who can read
/// it.
fn tell(err: &mut impl Write, name: &str, file: &Path, exported: &Exported) -> std::io::Result<()> {
    let versions = if exported.first_version == exported.last_version {
        format!("version {}", exported.first_version)
    } else {
        format!(
            "versions {} to {}",
            exported.first_version, exported.last_version
        )
    };
    if let Sealed::KeyFile {
        path,
        created: true,
    } = &exported.sealed
    {
        writeln!(
            err,
            "Made the key file {} with a new 24-word export phrase.",
            escaped_path(path)
        )?;
    }
    writeln!(
        err,
        "Exported {versions} of {name} ({}, {}) to {}: {} bytes.\n",
        counted(exported.versions, "version"),
        counted(exported.entries, "entry"),
        escaped_path(file),
        exported.bytes
    )?;
    writeln!(
        err,
        "This file lists the paths, names, kinds, sizes, permissions and times of every \
         entry in {versions} of {name}, the targets of its links, what a run could not \
         read, and which destinations (by number and kind) hold each version. It holds no \
         file content, and nothing of what the catalog records of destinations' addresses, \
         of keys and their wraps, of markers and namespaces, or of chunk, content and pack \
         identities. The names, paths and link targets of your files are in it as they are, \
         and so is whatever they spell: a link to a destination spells its path."
    )?;
    writeln!(
        err,
        "Sizes, times to the nanosecond, the shape of the tree and its changes between \
         versions tell when the machine is used and can identify known files; the times of \
         the runs and of this export are in it. Anyone who can read it sees all of that."
    )?;
    let sealing = match &exported.sealed {
        Sealed::Plain => {
            "Not sealed: whoever stores or receives this file can read it.".to_string()
        }
        Sealed::FreshKey => sealed_with("the 24-word export phrase printed above"),
        Sealed::KeyFile { path, .. } => {
            sealed_with(&format!("the export phrase in {}", escaped_path(path)))
        }
    };
    writeln!(err, "{sealing}")?;
    if let Some(left) = &exported.scratch_left {
        writeln!(err, "\n{left}")?;
    }
    Ok(())
}

fn counted(count: u64, one: &str) -> String {
    match (count, one.strip_suffix('y')) {
        (1, _) => format!("1 {one}"),
        (_, Some(stem)) => format!("{count} {stem}ies"),
        (_, None) => format!("{count} {one}s"),
    }
}

fn sealed_with(key: &str) -> String {
    format!(
        "Sealed: it opens only with {key}. Its header shows the public backup ID even without \
         the phrase. A web page you give the phrase to can read all of it; sealing protects \
         the file where it is stored, not from the page that opens it."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        create::{CreateBackupRequest, created},
        export::ViewKey,
        testing::TempRoot,
    };
    use anyhow::anyhow;
    use std::{fs, path::PathBuf};

    /// A backup with one completed version, in its own configuration
    /// directory.
    async fn backup() -> Result<(TempRoot, GlobalArgs)> {
        // By its real path: a source directory reached through a link (as
        // the temporary directory of macOS is) is refused by a run.
        let dir = TempRoot::new()?;
        let cfg = dir.path().join("cfg");
        let src = dir.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        fs::write(src.join("notes.txt"), b"notes")?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                dir.path()
                    .join("destination")
                    .to_string_lossy()
                    .into_owned(),
            ],
        })?;
        crate::engine::export::tests::run(&cfg).await?;
        Ok((dir, GlobalArgs::new(&cfg, false)))
    }

    fn action(file: PathBuf, plain: bool, key_file: Option<PathBuf>) -> Action {
        Action::Export {
            name: "t".into(),
            file,
            version: None,
            plain,
            key_file,
            temp_dir: None,
        }
    }

    fn exported(globals: &GlobalArgs, action: Action) -> Result<(String, String)> {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        handle_with(action, globals, &mut out, &mut err)?;
        Ok((String::from_utf8(out)?, String::from_utf8(err)?))
    }

    /// A sealed export gives its key as the one line of standard output,
    /// with `-q` too, and the key opens it; the summary and the warning go
    /// to standard error, which `-q` leaves empty.
    #[tokio::test]
    async fn the_fresh_key_alone_is_on_standard_output() -> Result<()> {
        let (dir, globals) = backup().await?;
        let file = dir.path().join("out.bkv");
        let (out, err) = exported(&globals, action(file.clone(), false, None))?;
        let key = out
            .strip_suffix('\n')
            .ok_or_else(|| anyhow!("no line: {out:?}"))?;
        assert!(!key.contains('\n'));
        let opened = crate::engine::export::tests::open(
            &fs::read(&file)?,
            &ViewKey::parse(key.as_bytes())?,
        )?;
        assert!(opened.starts_with(b"SQLite format 3\0"));
        assert!(
            err.contains("Sealed: it opens only with the 24-word export phrase printed above.")
        );
        assert!(err.contains("Anyone who can read it sees all of that."));
        assert!(err.contains("public backup ID"));
        // What the names spell is said, a destination's path included.
        assert!(err.contains("a link to a destination spells its path"));
        assert!(!err.contains("no destination address"));

        let quiet = GlobalArgs::new(&globals.home, true);
        let second = dir.path().join("second.bkv");
        let (out, err) = exported(&quiet, action(second.clone(), false, None))?;
        assert_eq!(out.split_ascii_whitespace().count(), 24);
        assert!(ViewKey::parse(out.as_bytes()).is_ok());
        assert_eq!(err, "");
        Ok(())
    }

    /// With a key file or `--plain`, nothing goes to standard output.
    #[tokio::test]
    async fn no_key_is_printed_when_none_was_made_for_the_export() -> Result<()> {
        let (dir, globals) = backup().await?;
        let key_file = dir.path().join("view.key");
        let (out, err) = exported(
            &globals,
            action(dir.path().join("a.bkv"), false, Some(key_file.clone())),
        )?;
        assert_eq!(out, "");
        assert!(err.contains("Made the key file"));
        assert!(err.contains(&format!("the export phrase in {}", escaped_path(&key_file))));

        let (out, err) = exported(&globals, action(dir.path().join("b.db"), true, None))?;
        assert_eq!(out, "");
        assert!(err.contains("Not sealed: whoever stores or receives this file can read it."));
        Ok(())
    }

    /// Standard output that cannot take the key, and that a file took the
    /// export's name before it failed.
    struct Refusing {
        replacement: PathBuf,
        file: PathBuf,
    }

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            fs::rename(&self.replacement, &self.file)?;
            Err(std::io::Error::other("standard output is closed"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// When the key cannot be given, the export is removed; a file that took
    /// its name meanwhile is left, and the error says so.
    #[tokio::test]
    async fn an_export_whose_key_cannot_be_given_is_removed() -> Result<()> {
        let (dir, globals) = backup().await?;
        let file = dir.path().join("out.bkv");
        let mut closed = Vec::new();
        let given = handle_with(
            action(file.clone(), false, None),
            &globals,
            &mut FailingWriter,
            &mut closed,
        );
        let err = given.err().ok_or_else(|| anyhow!("exported"))?;
        assert!(
            format!("{err:#}").contains("Cannot give the view key"),
            "{err:#}"
        );
        assert!(!file.exists());

        let replacement = dir.path().join("someone else's");
        fs::write(&replacement, b"someone else's")?;
        let mut refusing = Refusing {
            replacement,
            file: file.clone(),
        };
        let given = handle_with(
            action(file.clone(), false, None),
            &globals,
            &mut refusing,
            &mut closed,
        );
        let err = given.err().ok_or_else(|| anyhow!("exported"))?;
        assert!(format!("{err:#}").contains("was left in place"), "{err:#}");
        assert_eq!(fs::read(&file)?, b"someone else's");
        Ok(())
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("standard output is closed"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
