//! `backup unseal`: the export a sealed export holds, written to a new file
//! as `export --plain` would have written it.
//!
//! The sealed file is read a frame at a time and each frame, once it is
//! authentic, goes through the decompression into the output, so memory
//! does not grow with the export. The output is made as `export` makes its
//! own ([`Made`]: new, owner-only, never over what exists) and removed again
//! when anything fails: a key that does not open it, a file that is damaged,
//! cut short or longer than what was sealed, or what it holds not being an
//! export. It needs no configuration directory, no backup and no lock.

use super::{
    ViewKey,
    build::{APPLICATION_ID, EXPORT_FORMAT},
    made::Made,
    seal,
};
use crate::utils::format::escaped_path;
use anyhow::{Context, Result, bail};
use std::{
    fs::File,
    io::{self, BufWriter},
    os::unix::fs::FileExt,
    path::Path,
};

/// What an unsealing wrote.
#[derive(Debug)]
pub struct Unsealed {
    /// The length of the export written.
    pub bytes: u64,
    /// Its export format.
    pub format: i64,
}

/// Write the export that the sealed export `sealed` holds to `file`, which
/// must not exist, if `key` opens it.
///
/// # Errors
/// Returns an error if `sealed` cannot be read, `file` exists or cannot be
/// made or written, `key` does not open `sealed`, `sealed` is not whole, or
/// what it holds is not marked as an export of a format this release reads
/// (the marks in its header: nothing else of the database is looked at).
/// What this command made at `file` is removed after an error, or the error
/// says it could not be (what took its name meanwhile is left, and the error
/// says so).
pub fn unseal(sealed: &Path, file: &Path, key: &ViewKey) -> Result<Unsealed> {
    let input =
        File::open(sealed).with_context(|| format!("Cannot open {}", escaped_path(sealed)))?;
    let output = Made::create(file)?;
    match write(&input, &output, key) {
        Ok(unsealed) => Ok(unsealed),
        Err(err) => {
            Err(output.discard(err.context(format!("Cannot unseal {}", escaped_path(sealed)))))
        }
    }
}

fn write(input: &File, output: &Made, key: &ViewKey) -> Result<Unsealed> {
    let out = seal::open_into(input, BufWriter::new(output.file()), key)?;
    out.into_inner().map_err(io::IntoInnerError::into_error)?;
    let format = export_format(output.file())?;
    output.sync()?;
    Ok(Unsealed {
        bytes: output.file().metadata()?.len(),
        format,
    })
}

/// The export format of the SQLite file `file`, read from its header (no
/// connection is opened): it has to be a database marked as an export, of
/// a format this release reads.
fn export_format(file: &File) -> Result<i64> {
    let mut header = [0_u8; 100];
    if file.read_exact_at(&mut header, 0).is_err() || !header.starts_with(b"SQLite format 3\0") {
        bail!("what it holds is not an SQLite database");
    }
    let field = |at: usize| -> i64 {
        header
            .get(at..at + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map_or(0, |bytes| i64::from(u32::from_be_bytes(bytes)))
    };
    // The header's user version (at 60) and application id (at 68).
    let (format, application) = (field(60), field(68));
    if application != APPLICATION_ID {
        bail!("what it holds is an SQLite database, but not an export");
    }
    if format != EXPORT_FORMAT {
        bail!("it holds an export of format {format}; this release reads format {EXPORT_FORMAT}");
    }
    Ok(format)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::sealing::{FRAME_LEN, SEALED_FRAME_LEN};
    use anyhow::anyhow;
    use rand::Rng;
    use std::fs;

    /// The 41 bytes before the first frame.
    const HEADER_LEN: usize = 8 + 1 + 32;

    fn noise(len: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; len];
        rand::rng().fill_bytes(&mut bytes);
        bytes
    }

    /// `content` sealed under `key`.
    fn sealed(content: &[u8], key: &ViewKey) -> Result<Vec<u8>> {
        seal::seal(content, Vec::new(), key)
    }

    /// Unsealing `bytes` fails, and leaves nothing at the output.
    fn refused(dir: &Path, bytes: &[u8], key: &ViewKey, what: &str) -> Result<String> {
        let input = dir.join("in.bkv");
        let output = dir.join("out.db");
        fs::write(&input, bytes)?;
        let err = unseal(&input, &output, key)
            .err()
            .ok_or_else(|| anyhow!("{what}: unsealed"))?;
        assert!(!output.exists(), "{what}: left {}", output.display());
        fs::remove_file(&input)?;
        Ok(format!("{err:#}"))
    }

    /// Whatever opens but is not an export (not SQLite, a catalog, an
    /// export of another format) is refused and not left behind; a cut in
    /// the header, within a frame or at a frame (the last one missing), a
    /// changed byte, a byte added, or another key, and nothing is left
    /// either.
    #[test]
    fn only_a_whole_export_under_its_key_is_unsealed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ViewKey::random();

        let what = refused(
            dir.path(),
            &sealed(&noise(3 * FRAME_LEN + 100), &key)?,
            &key,
            "noise",
        )?;
        assert!(what.contains("not an SQLite database"), "{what}");

        let mut catalog = b"SQLite format 3\0".to_vec();
        catalog.resize(4096, 0);
        let what = refused(
            dir.path(),
            &sealed(&catalog, &key)?,
            &key,
            "another database",
        )?;
        assert!(what.contains("not an export"), "{what}");

        let mut later = catalog.clone();
        for (at, value) in [(60, 2_u32), (68, 0x6263_6B76)] {
            later
                .get_mut(at..at + 4)
                .ok_or_else(|| anyhow!("short"))?
                .copy_from_slice(&value.to_be_bytes());
        }
        let what = refused(dir.path(), &sealed(&later, &key)?, &key, "format 2")?;
        assert!(what.contains("export of format 2"), "{what}");

        let whole = sealed(&noise(3 * FRAME_LEN + 100), &key)?;
        let frames = HEADER_LEN + 3 * SEALED_FRAME_LEN;
        assert!(whole.len() > frames);
        let mut changed = whole.clone();
        if let Some(byte) = changed.get_mut(HEADER_LEN + SEALED_FRAME_LEN + 7) {
            *byte ^= 0x40;
        }
        let mut longer = whole.clone();
        longer.extend_from_slice(b"more");
        for (what, bytes) in [
            ("in the header", whole.get(..20)),
            ("empty", whole.get(..0)),
            ("header only", whole.get(..HEADER_LEN)),
            ("within a frame", whole.get(..HEADER_LEN + 1000)),
            ("the last frame missing", whole.get(..frames)),
            ("a byte changed", Some(changed.as_slice())),
            ("bytes added", Some(longer.as_slice())),
        ] {
            let bytes = bytes.ok_or_else(|| anyhow!("{what}: out of range"))?;
            refused(dir.path(), bytes, &key, what)?;
        }
        let what = refused(dir.path(), &whole, &ViewKey::random(), "another key")?;
        assert!(what.contains("does not open with this view key"), "{what}");
        Ok(())
    }

    /// An existing file is never replaced, nor what a link at it leads to.
    #[test]
    fn an_existing_file_is_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ViewKey::random();
        let input = dir.path().join("in.bkv");
        fs::write(&input, sealed(b"anything", &key)?)?;
        let output = dir.path().join("out.db");
        fs::write(&output, b"keep")?;
        let what = format!(
            "{:#}",
            unseal(&input, &output, &key)
                .err()
                .ok_or_else(|| anyhow!("replaced"))?
        );
        assert!(what.contains("exists"), "{what}");
        assert_eq!(fs::read(&output)?, b"keep");
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&output, &link)?;
        assert!(unseal(&input, &link, &key).is_err());
        assert_eq!(fs::read(&output)?, b"keep");
        Ok(())
    }
}
