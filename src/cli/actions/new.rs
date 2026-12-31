use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::create::{CreateBackupRequest, create_with_probes, exposed_catalog},
};
use anyhow::{Result, anyhow};
use std::io::Write;

/// Handle the create action.
///
/// # Errors
/// Returns an error if the backup database cannot be created or initialized.
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let made = match &action {
        Action::New { name, config, .. } => Some((name.clone(), config.clone())),
        _ => None,
    };
    // Standard output is taken only once the backup is made: a destination
    // is enrolled on a thread of its own, which may log there meanwhile.
    handle_to(
        action,
        || std::io::stdout().lock(),
        |warnings| {
            if !globals.quiet {
                for warning in warnings {
                    let _ = writeln!(std::io::stderr(), "Warning: {warning}");
                }
            }
        },
    )?;
    if !globals.quiet
        && let Some((name, config)) = made
        && let Some(exposed) = exposed_catalog(&config, &name)
    {
        let _ = writeln!(std::io::stderr(), "{exposed}");
    }
    Ok(())
}

/// [`handle`], which gives the recovery phrase to what `out` gives once the
/// backup is made.
fn handle_to<W: Write>(
    action: Action,
    out: impl FnOnce() -> W,
    probes: impl FnOnce(&[String]),
) -> Result<()> {
    if let Action::New {
        name,
        config,
        directory,
        file,
        destination,
        retention,
    } = action
    {
        let created = create_with_probes(
            CreateBackupRequest {
                name,
                config_dir: config,
                directories: directory.unwrap_or_default(),
                files: file.unwrap_or_default(),
                destinations: destination,
                retention,
            },
            probes,
        )?;

        // The backup is finished only once the phrase was given: without it,
        // nothing stored under its keys could ever be recovered.
        // The output is let go before anything else: what is taken back may log
        // there, from a thread of its own.
        let mut output = out();
        let given = print_recovery_phrase(
            &mut output,
            created.recovery_phrase(),
            "Write these words down and keep them off this machine. Without them, or those of \
             another recipient, nobody can restore this backup.\n\nEvery version is kept and storage grows with each run.",
        ).and_then(|()| {
            writeln!(output, "Backup reference: {}", created.reference())?;
            output.flush()
        });
        drop(output);
        if let Err(err) = given {
            return Err(created.abandon(anyhow!(
                "The recovery phrase could not be shown ({err}): the backup was not \
                 finished. Run `backup new` again"
            )));
        }
        created.finish()?;
    }

    Ok(())
}

pub(crate) fn print_recovery_phrase(
    out: &mut impl Write,
    recovery_phrase: &str,
    advice: &str,
) -> std::io::Result<()> {
    writeln!(out, "Your recovery phrase is:\n")?;
    writeln!(out, "[ {recovery_phrase} ]\n")?;
    writeln!(out, "{advice}")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db::sqlite::SqliteCatalog, engine::testing::TempRoot};

    /// Output that does not take what is written, as a closed pipe.
    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }
    }

    fn new(cfg: &std::path::Path) -> Action {
        Action::New {
            retention: Vec::new(),
            name: "t".to_string(),
            config: cfg.to_path_buf(),
            directory: None,
            file: None,
            destination: Vec::new(),
        }
    }

    /// A `new` whose phrase could not be given takes back the markers it
    /// wrote at its destinations, and leaves no staging directory: they are
    /// of a backup nobody has the phrase of.
    #[test]
    fn a_new_whose_phrase_was_not_given_leaves_no_marker() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let disk = tmp.path().join("disk");
        crate::engine::create::make_config_dir(&cfg)?;
        let Action::New {
            name,
            config,
            directory,
            file,
            ..
        } = new(&cfg)
        else {
            return Err(anyhow!("not a new"));
        };
        let action = Action::New {
            retention: Vec::new(),
            name,
            config,
            directory,
            file,
            destination: vec![disk.to_string_lossy().into_owned()],
        };
        assert!(handle_to(action, || Broken, |_| {}).is_err());
        let markers: Vec<std::path::PathBuf> = std::fs::read_dir(&disk)?
            .map(|entry| Ok(entry?.path().join("destination")))
            .collect::<Result<_>>()?;
        assert!(
            !markers.is_empty() && markers.iter().all(|marker| !marker.exists()),
            "{markers:?}"
        );
        let left: Vec<_> = std::fs::read_dir(&cfg)?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<Result<_>>()?;
        assert!(
            left.iter()
                .all(|name| !name.to_string_lossy().starts_with(".new-")),
            "{left:?}"
        );
        Ok(())
    }

    /// The backup is finished only once its phrase was written out: where it
    /// cannot be, `new` fails and the backup is no backup, until a `new` that
    /// gives the phrase makes it anew.
    #[test]
    fn a_backup_whose_phrase_was_not_given_is_not_finished() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().to_path_buf();

        let Err(err) = handle_to(new(&cfg), || Broken, |_| {}) else {
            return Err(anyhow!("finished without giving the phrase"));
        };
        assert!(err.to_string().contains("was not finished"), "{err:#}");
        assert!(!cfg.join("t.db").exists());

        let mut out = Vec::new();
        handle_to(new(&cfg), || &mut out, |_| {})?;
        let shown = String::from_utf8(out)?;
        let phrase = shown
            .lines()
            .find_map(|line| line.strip_prefix("[ ")?.strip_suffix(" ]"))
            .ok_or_else(|| anyhow!("missing phrase"))?;
        assert_eq!(phrase.split_ascii_whitespace().count(), 24);
        assert_eq!(shown.matches(phrase).count(), 1);
        assert!(!shown.contains(" 1. "));
        assert!(shown.contains("Backup reference: backup-ref-1"));
        assert!(shown.contains("Your recovery phrase is"));
        assert!(shown.contains("keep them off this machine"));
        assert!(shown.contains("nobody can restore this backup"));
        SqliteCatalog::open(&cfg.join("t.db"))?;

        Ok(())
    }
}
