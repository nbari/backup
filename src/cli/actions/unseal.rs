use crate::{
    cli::{actions::Action, globals::GlobalArgs},
    engine::export::{Unsealed, ViewKey, unseal},
    utils::format::escaped_path,
};
use anyhow::{Context, Result};
use std::{io::Write, path::Path};
use zeroize::Zeroizing;

/// Handle the unseal action.
///
/// # Errors
/// Returns an error if the export phrase cannot be had, or the export cannot be
/// unsealed (then nothing is left at the file).
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    handle_with(action, globals, &mut std::io::stderr().lock())
}

/// [`handle`], with standard error given: what was written goes there,
/// unless `-q`.
fn handle_with(action: Action, globals: &GlobalArgs, err: &mut impl Write) -> Result<()> {
    let Action::Unseal {
        sealed,
        file,
        key_file,
    } = action
    else {
        return Ok(());
    };
    let key = match key_file {
        Some(path) => ViewKey::in_file(&path)?,
        None => asked(&sealed)?,
    };
    let unsealed = unseal(&sealed, &file, &key)?;
    if !globals.quiet {
        // A notice: the file is written whether or not it can be.
        let _ = tell(err, &sealed, &file, &unsealed);
    }
    Ok(())
}

/// The export phrase, asked for on the terminal without showing it.
fn asked(sealed: &Path) -> Result<ViewKey> {
    let text = Zeroizing::new(
        rpassword::prompt_password(format!(
            "Enter the 24-word export phrase for {}: ",
            escaped_path(sealed)
        ))
        .context("Cannot read the export phrase from the terminal")?,
    );
    ViewKey::parse(text.trim().as_bytes())
}

fn tell(
    err: &mut impl Write,
    sealed: &Path,
    file: &Path,
    unsealed: &Unsealed,
) -> std::io::Result<()> {
    writeln!(
        err,
        "Unsealed {} to {}: {} bytes, export format {}. It is not sealed: anyone who can \
         read it sees the whole file tree of the export.",
        escaped_path(sealed),
        escaped_path(file),
        unsealed.bytes,
        unsealed.format
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::exit;
    use anyhow::anyhow;
    use std::fs;

    fn action(sealed: &Path, file: &Path, key_file: &Path) -> Action {
        Action::Unseal {
            sealed: sealed.to_path_buf(),
            file: file.to_path_buf(),
            key_file: Some(key_file.to_path_buf()),
        }
    }

    /// With a key file, what the export holds is written and told; a key
    /// file that is missing is not made, and fails with status 1.
    #[test]
    fn a_key_file_unseals() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let globals = GlobalArgs::new(&dir.path().join("no-configuration"), false);
        let key_file = dir.path().join("view.key");
        let (key, _) = ViewKey::from_file(&key_file)?;
        let sealed = dir.path().join("in.bkv");
        crate::engine::export::tests::sealed_export(&sealed, &key)?;

        let file = dir.path().join("out.db");
        let mut told = Vec::new();
        handle_with(action(&sealed, &file, &key_file), &globals, &mut told)?;
        let told = String::from_utf8(told)?;
        assert!(told.starts_with("Unsealed "), "{told}");
        assert!(told.contains("export format 1"), "{told}");
        assert!(fs::read(&file)?.starts_with(b"SQLite format 3\0"));

        let quiet = GlobalArgs::new(&globals.home, true);
        let mut told = Vec::new();
        handle_with(
            action(&sealed, &dir.path().join("quiet.db"), &key_file),
            &quiet,
            &mut told,
        )?;
        assert_eq!(told, b"");

        let absent = dir.path().join("absent.key");
        let err = handle_with(
            action(&sealed, &dir.path().join("none.db"), &absent),
            &globals,
            &mut Vec::new(),
        )
        .err()
        .ok_or_else(|| anyhow!("unsealed without a key"))?;
        assert_eq!(exit::status(&err), exit::FAILURE);
        assert!(!absent.exists());
        assert!(!dir.path().join("none.db").exists());
        assert!(!globals.home.exists());
        Ok(())
    }
}
