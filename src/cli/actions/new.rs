use crate::{
    cli::actions::Action,
    engine::create::{CreateBackupRequest, create},
};
use anyhow::{Result, anyhow};
use std::io::Write;

/// Handle the create action.
///
/// # Errors
/// Returns an error if the backup database cannot be created or initialized.
pub fn handle(action: Action) -> Result<()> {
    // Standard output is taken only once the backup is made: a destination
    // is enrolled on a thread of its own, which may log there meanwhile.
    handle_to(action, || std::io::stdout().lock())
}

/// [`handle`], which gives the recovery phrase to what `out` gives once the
/// backup is made.
fn handle_to<W: Write>(action: Action, out: impl FnOnce() -> W) -> Result<()> {
    if let Action::New {
        name,
        config,
        directory,
        file,
        destination,
    } = action
    {
        let created = create(CreateBackupRequest {
            name,
            config_dir: config,
            directories: directory.unwrap_or_default(),
            files: file.unwrap_or_default(),
            destinations: destination,
        })?;

        // The backup is finished only once the phrase was given: without it,
        // nothing stored under its keys could ever be recovered.
        print_recovery_phrase(&mut out(), created.recovery_phrase()).map_err(|err| {
            anyhow!(
                "The recovery phrase could not be shown ({err}): the backup was not \
                     finished. Run `backup new` again"
            )
        })?;
        created.finish()?;
    }

    Ok(())
}

fn print_recovery_phrase(out: &mut impl Write, recovery_phrase: &str) -> std::io::Result<()> {
    let words: Vec<&str> = recovery_phrase.split_whitespace().collect();

    writeln!(out, "Your recovery phrase is:\n")?;
    writeln!(out, "[ {recovery_phrase} ]\n")?;

    for (i, word) in words.iter().enumerate() {
        write!(out, "{:2}. {:12}", i + 1, word)?;
        if (i + 1) % 4 == 0 {
            writeln!(out)?;
        }
    }

    writeln!(
        out,
        "\n\nPlease write this down and store it in a safe place."
    )?;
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
            name: "t".to_string(),
            config: cfg.to_path_buf(),
            directory: None,
            file: None,
            destination: Vec::new(),
        }
    }

    /// The backup is finished only once its phrase was written out: where it
    /// cannot be, `new` fails and the backup is no backup, until a `new` that
    /// gives the phrase makes it anew.
    #[test]
    fn a_backup_whose_phrase_was_not_given_is_not_finished() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().to_path_buf();

        let Err(err) = handle_to(new(&cfg), || Broken) else {
            return Err(anyhow!("finished without giving the phrase"));
        };
        assert!(err.to_string().contains("was not finished"), "{err:#}");
        assert!(!cfg.join("t.db").exists());

        let mut out = Vec::new();
        handle_to(new(&cfg), || &mut out)?;
        assert!(String::from_utf8(out)?.contains("Your recovery phrase is"));
        SqliteCatalog::open(&cfg.join("t.db"))?;

        Ok(())
    }
}
