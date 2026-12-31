//! Format 1 local export: the recipient wrap followed by one sealed inner frame.

use super::ViewKey;
use crate::format1::{
    hpke::{ExportWrap, KEY_WRAP_LEN, new_export},
    inner_frame::InnerFrame,
    sealed_stream::{StreamContext, StreamLength},
    sign::BackupId,
    tree::ExportId,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

const PREFIX: &[u8; 10] = b"backupX\0\x01\x01";
pub(super) const HEADER_LEN: usize = PREFIX.len() + 32 + 16 + KEY_WRAP_LEN;
pub(super) const LIMIT: u64 = 1 << 40;

pub(super) fn seal<W: Write>(
    input: impl Read,
    mut out: W,
    view: &ViewKey,
    backup: BackupId,
    scratch: &Path,
) -> Result<W> {
    let mut input = input.take(LIMIT + 1);
    let frame = InnerFrame::compress(&mut input, scratch)?;
    ensure!(input.limit() != 0, "export database exceeds 1 TiB");
    ensure!(frame.framed_len() <= LIMIT, "export frame exceeds 1 TiB");
    let length = StreamLength::from_plain(frame.framed_len())?;
    let export = new_export(backup)?;
    let wrap = ExportWrap::seal(&view.root.recipient_key()?, &export)?;
    out.write_all(PREFIX)?;
    out.write_all(backup.as_bytes())?;
    out.write_all(export.id().as_bytes())?;
    out.write_all(wrap.as_bytes())?;
    export.seal_stream(frame.into_reader(), &mut out, length)?;
    Ok(out)
}

/// Authenticate and decompress into anonymous staging in `scratch`. The caller
/// checks the SQLite marks before copying anything into its output file.
pub(super) fn open_file(
    mut input: impl Read,
    size: u64,
    view: &ViewKey,
    scratch: &Path,
) -> Result<File> {
    let length = StreamLength::from_sealed(
        size.checked_sub(u64::try_from(HEADER_LEN)?)
            .context("it is too short for a sealed export")?,
    )?;
    ensure!(length.plain() <= LIMIT, "export frame exceeds 1 TiB");
    let mut prefix = [0; PREFIX.len()];
    input.read_exact(&mut prefix)?;
    ensure!(
        &prefix == PREFIX,
        "not a supported sealed export (format 1, suite 1)"
    );
    let mut backup = [0; 32];
    let mut id = [0; 16];
    let mut wrap = [0; KEY_WRAP_LEN];
    input.read_exact(&mut backup)?;
    input.read_exact(&mut id)?;
    input.read_exact(&mut wrap)?;
    let backup = BackupId::parse(&backup)?;
    let id = ExportId::parse(&id)?;
    let export = ExportWrap::parse(&wrap)?
        .open(&view.root, &backup, &id)
        .context("it does not open with this view key: wrong export phrase or damaged file")?;
    let staged = InnerFrame::open(
        input,
        length,
        export.expose_secret().try_into()?,
        &StreamContext::Export(&backup, &id).associated_data(),
        LIMIT,
        LIMIT,
        scratch,
    )?;
    Ok(staged.verify(|_| Ok(()))?)
}

#[cfg(test)]
pub(super) fn open(sealed: &[u8], key: &ViewKey) -> Result<Vec<u8>> {
    let scratch = tempfile::tempdir()?;
    let mut file = open_file(sealed, u64::try_from(sealed.len())?, key, scratch.path())?;
    let mut plain = Vec::new();
    std::io::copy(&mut file, &mut plain)?;
    Ok(plain)
}

#[cfg(test)]
pub(super) fn seal_test(input: impl Read, key: &ViewKey) -> Result<Vec<u8>> {
    let scratch = tempfile::tempdir()?;
    seal(
        input,
        Vec::new(),
        key,
        BackupId::parse(&[7; 32])?,
        scratch.path(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format1::sealed_stream::{FRAME_LEN, SEALED_FRAME_LEN};
    use rand::Rng;
    use serde_json::Value;
    use std::{fs, io};

    /// The format specification's independent, opaque export also opens
    /// through the engine, including its complete header and recipient wrap.
    #[test]
    fn the_known_answer_opens_and_seals_again() -> Result<()> {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/format1/vectors.json");
        let vectors: Value = serde_json::from_reader(File::open(path)?)?;
        let field = |path: &str| {
            vectors
                .pointer(path)
                .and_then(Value::as_str)
                .context("missing vector")
        };
        let key = ViewKey::parse(field("/done/founder.words/out")?.as_bytes())?;
        let plain = hex::decode(field("/done/local.export/in/plain")?)?;
        let wire = hex::decode(field("/done/local.export/out")?)?;
        assert_eq!(open(&wire, &key)?, plain);
        let scratch = tempfile::tempdir()?;
        let backup = BackupId::parse(&hex::decode(field("/done/backup_id/out")?)?)?;
        let fresh = seal(plain.as_slice(), Vec::new(), &key, backup, scratch.path())?;
        assert_eq!(fresh.get(..42), wire.get(..42));
        assert_eq!(open(&fresh, &key)?, plain);
        let oversized = hex::decode(field("/done/local.export_output_oversize/in/wire")?)?;
        assert!(open(&oversized, &key).is_err());
        Ok(())
    }

    #[test]
    fn oversized_framing_is_refused_before_reading() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let size = u64::try_from(HEADER_LEN)? + StreamLength::from_plain(LIMIT + 1)?.sealed();
        let error = open_file(io::empty(), size, &ViewKey::random()?, scratch.path())
            .err()
            .context("accepted an oversized frame")?;
        assert!(error.to_string().contains("exceeds 1 TiB"));
        assert_eq!(fs::read_dir(scratch.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_sealed_export_opens_only_whole_and_with_its_key() -> Result<()> {
        let key = ViewKey::random()?;
        let mut plain = vec![0; 3 * FRAME_LEN + 100];
        rand::rng().fill_bytes(&mut plain);
        let sealed = seal_test(plain.as_slice(), &key)?;
        assert_eq!(open(&sealed, &key)?, plain);
        assert!(open(&sealed, &ViewKey::random()?).is_err());
        let (header, body) = sealed.split_at(HEADER_LEN);
        let frames: Vec<_> = body.chunks(SEALED_FRAME_LEN).collect();
        assert_eq!(frames.len(), 4);
        for order in [
            &[0, 1, 2][..],
            &[],
            &[1, 2, 3],
            &[0, 1, 1, 2, 3],
            &[1, 0, 2, 3],
            &[0, 1, 2, 3, 3],
        ] {
            let mut changed = header.to_vec();
            for index in order {
                changed.extend_from_slice(frames.get(*index).context("missing frame")?);
            }
            assert!(open(&changed, &key).is_err(), "{order:?}");
        }
        // Every header field, including the encapsulation and wrapped key.
        let mut places = vec![0, 7, 8, 9, 10, 41, 42, 57, 58, HEADER_LEN - 1];
        for start in (HEADER_LEN..sealed.len()).step_by(SEALED_FRAME_LEN) {
            places.extend([start, (start + SEALED_FRAME_LEN).min(sealed.len()) - 1]);
        }
        for at in places {
            let mut changed = sealed.clone();
            *changed.get_mut(at).context("missing field")? ^= 1;
            assert!(open(&changed, &key).is_err(), "byte {at}");
        }
        for cut in [1, 16, 17, 1000] {
            assert!(open(sealed.get(..sealed.len() - cut).context("cut")?, &key).is_err());
        }
        let mut longer = sealed;
        longer.push(0);
        assert!(open(&longer, &key).is_err());
        Ok(())
    }

    #[test]
    fn every_sealing_has_its_own_export_id() -> Result<()> {
        let key = ViewKey::random()?;
        let one = seal_test(b"tree".as_slice(), &key)?;
        let two = seal_test(b"tree".as_slice(), &key)?;
        assert_ne!(one.get(42..58), two.get(42..58));
        assert_eq!(open(&one, &key)?, open(&two, &key)?);
        Ok(())
    }
}
