//! The sealed export (export envelope, version 1):
//!
//! ```text
//! magic "backupV\0" (8) ‖ version 1 (1) ‖ salt (32) ‖ frame ‖ … ‖ last frame
//! ```
//!
//! The frames are those of a blob (`utils::sealing`): the export compressed
//! as one zstd frame is cut into frames of 64 KiB, each sealed with
//! ChaCha20-Poly1305, its nonce three zero bytes, its number as 8 bytes
//! big-endian and a byte that is 1 for the last frame and 0 otherwise. The
//! key is HKDF-SHA256 of the view key under the salt with the label below,
//! fresh for every export even when a key file seals many; the associated
//! data of every frame is the 41 bytes of the header.

use super::key::ViewKey;
use crate::utils::sealing::{FRAME_LEN, compressed_frames, compressed_unframer};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

/// What a sealed export begins with.
const MAGIC: &[u8; 8] = b"backupV\0";
/// The envelope version.
const VERSION: u8 = 1;
/// The label of the frame key; another one is another envelope version.
const INFO: &[u8] = b"backup browse export v1";
/// `magic ‖ version ‖ salt`.
const HEADER_LEN: usize = MAGIC.len() + 1 + 32;

fn header(salt: &[u8; 32]) -> Vec<u8> {
    [MAGIC.as_slice(), &[VERSION], salt].concat()
}

/// The key the frames are sealed under.
fn frame_key(view: &ViewKey, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), view.bytes())
        .expand(INFO, key.as_mut())
        .map_err(|err| anyhow!("Cannot derive the key of the export: {err}"))?;
    Ok(key)
}

/// Seal what `input` gives to `out` under `view`, with a fresh salt, and give
/// `out` back once the last frame is written.
///
/// # Errors
/// Returns an error if `input` cannot be read, or `out` written.
pub(super) fn seal<W: Write>(input: impl Read, out: W, view: &ViewKey) -> Result<W> {
    let mut salt = [0_u8; 32];
    rand::rng().fill_bytes(&mut salt);
    seal_with_salt(input, out, view, &salt)
}

fn seal_with_salt<W: Write>(
    mut input: impl Read,
    mut out: W,
    view: &ViewKey,
    salt: &[u8; 32],
) -> Result<W> {
    let header = header(salt);
    out.write_all(&header)?;
    let key = frame_key(view, salt)?;
    let mut sealed = compressed_frames(out, &key, header)?;
    io::copy(&mut input, &mut sealed)?;
    let frames = sealed
        .finish()
        .map_err(|err| anyhow!("compression failed: {err}"))?;
    Ok(frames.finish()?)
}

/// What `sealed` holds, if `view` opens it: see [`open_into`].
#[cfg(test)]
pub(super) fn open(sealed: &[u8], view: &ViewKey) -> Result<Vec<u8>> {
    open_into(sealed, Vec::new(), view)
}

/// Write what `input` holds to `out`, a frame at a time, if `view` opens it,
/// and give `out` back: the header has to be this envelope's, every frame
/// authentic and in its place, the last one last, and the compressed stream
/// whole with nothing after it. What was written to `out` before an error is
/// to be thrown away. Memory is one sealed frame and the decompression's
/// window, whatever the length of the export.
///
/// # Errors
/// Returns an error if `input` cannot be read, is not a sealed export of
/// this envelope version, `view` does not open it or it is not whole, or
/// `out` cannot be written.
pub(super) fn open_into<W: Write>(mut input: impl Read, out: W, view: &ViewKey) -> Result<W> {
    let mut header = [0_u8; HEADER_LEN];
    input.read_exact(&mut header).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            anyhow!("it is too short for a sealed export")
        } else {
            anyhow::Error::from(err).context("Cannot read it")
        }
    })?;
    let (magic, rest) = header
        .split_first_chunk::<8>()
        .ok_or_else(|| anyhow!("it is too short for a sealed export"))?;
    let (version, salt) = rest
        .split_first()
        .ok_or_else(|| anyhow!("it is too short for a sealed export"))?;
    if magic != MAGIC {
        bail!("it is not a sealed export");
    }
    if *version != VERSION {
        bail!(
            "it is a sealed export of envelope version {version}, which this release does not open"
        );
    }
    let salt: &[u8; 32] = salt.try_into()?;
    let key = frame_key(view, salt)?;
    let mut opened = compressed_unframer(out, &key, header.to_vec())?;
    let mut buffer = vec![0_u8; FRAME_LEN];
    loop {
        let read = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(anyhow::Error::from(err).context("Cannot read it")),
        };
        opened
            .push(buffer.get(..read).unwrap_or_default())
            .map_err(refused)?;
    }
    opened.finish().map_err(refused)
}

/// What an error of the frames or the decompression says: a frame or the
/// stream that is not what was sealed under this key (another key, or bytes
/// changed, missing or added) is told as such; any other error (the output,
/// the decompression's own) as it is.
fn refused(err: io::Error) -> anyhow::Error {
    if err.kind() == io::ErrorKind::InvalidData {
        anyhow::Error::from(err).context(
            "it does not open with this view key: the key is another one, or the file is \
             damaged or incomplete",
        )
    } else {
        anyhow::Error::from(err).context("Cannot open it")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::sealing::SEALED_FRAME_LEN;
    use std::{fs, path::PathBuf};

    fn fixture() -> PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/export/sealed-1.kat")
    }

    /// The known answer: a key, a salt, a plaintext and what they seal to.
    struct Known {
        key: ViewKey,
        salt: [u8; 32],
        plaintext: Vec<u8>,
        sealed: Vec<u8>,
    }

    const KNOWN_KEY: [u8; 32] = [7; 32];
    const KNOWN_SALT: [u8; 32] = [9; 32];
    const KNOWN_PLAINTEXT: &[u8] = b"backup browse export, known answer\n";

    fn known() -> Result<Known> {
        let text = fs::read_to_string(fixture())?;
        let field = |name: &str| -> Result<&str> {
            text.lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
                .ok_or_else(|| anyhow!("no {name} in the fixture"))
        };
        Ok(Known {
            key: ViewKey::parse(field("key")?.as_bytes())?,
            salt: hex::decode(field("salt")?)?
                .try_into()
                .map_err(|_| anyhow!("salt"))?,
            plaintext: hex::decode(field("plaintext")?)?,
            sealed: hex::decode(field("sealed")?)?,
        })
    }

    fn sealed(plaintext: &[u8], view: &ViewKey, salt: &[u8; 32]) -> Result<Vec<u8>> {
        seal_with_salt(plaintext, Vec::new(), view, salt)
    }

    /// The known answer opens to its plaintext and is what the plaintext
    /// seals to under its key and salt: the envelope is what it was.
    #[test]
    fn the_known_answer_opens_and_seals_again() -> Result<()> {
        let known = known()?;
        assert_eq!(open(&known.sealed, &known.key)?, known.plaintext);
        assert_eq!(
            sealed(&known.plaintext, &known.key, &known.salt)?,
            known.sealed
        );
        Ok(())
    }

    /// Writes the known answer, and refuses to replace one that differs.
    #[test]
    #[ignore = "writes tests/fixtures/export"]
    fn export_write_sealed_fixture() -> Result<()> {
        let key = ViewKey::from_bytes(KNOWN_KEY);
        let sealed = sealed(KNOWN_PLAINTEXT, &key, &KNOWN_SALT)?;
        let text = format!(
            "# Export envelope 1: a view key, a salt, a plaintext and what they seal to.\n\
             key: {}\nsalt: {}\nplaintext: {}\nsealed: {}\n",
            key.text().as_str(),
            hex::encode(KNOWN_SALT),
            hex::encode(KNOWN_PLAINTEXT),
            hex::encode(sealed)
        );
        let path = fixture();
        match fs::read_to_string(&path) {
            Ok(old) => anyhow::ensure!(old == text, "Refusing to replace the fixture"),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, text)?;
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    /// What does not compress: as many frames as its length says.
    fn noise(len: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; len];
        rand::rng().fill_bytes(&mut bytes);
        bytes
    }

    /// A sealed export opens with its key only, as it was sealed: a changed
    /// byte anywhere, frames dropped, repeated or swapped, a cut at a frame or
    /// within one, or bytes after it, and it does not.
    #[test]
    fn a_sealed_export_opens_only_whole_and_with_its_key() -> Result<()> {
        let key = ViewKey::random();
        let plaintext = noise(3 * crate::utils::sealing::FRAME_LEN + 100);
        let sealed = seal(plaintext.as_slice(), Vec::new(), &key)?;
        assert_eq!(sealed.get(..MAGIC.len()), Some(MAGIC.as_slice()));
        assert_eq!(open(&sealed, &key)?, plaintext);
        assert!(open(&sealed, &ViewKey::random()).is_err());

        let (header, body) = sealed.split_at(HEADER_LEN);
        let frames: Vec<&[u8]> = body.chunks(SEALED_FRAME_LEN).collect();
        assert_eq!(frames.len(), 4);
        let join = |order: &[usize]| -> Vec<u8> {
            let mut joined = header.to_vec();
            for index in order {
                joined.extend_from_slice(frames.get(*index).copied().unwrap_or_default());
            }
            joined
        };
        assert_eq!(open(&join(&[0, 1, 2, 3]), &key)?, plaintext);
        for (what, order) in [
            ("cut at a frame", &[0, 1, 2][..]),
            ("no frame", &[]),
            ("without its first frame", &[1, 2, 3]),
            ("a frame twice", &[0, 1, 1, 2, 3]),
            ("two frames swapped", &[1, 0, 2, 3]),
            ("the last frame twice", &[0, 1, 2, 3, 3]),
        ] {
            assert!(open(&join(order), &key).is_err(), "{what}");
        }

        // Every byte of the header, and bytes of each frame and its tag.
        let mut places: Vec<usize> = (0..HEADER_LEN).collect();
        for start in (HEADER_LEN..sealed.len()).step_by(SEALED_FRAME_LEN) {
            places.extend([
                start,
                start + 1000,
                (start + SEALED_FRAME_LEN).min(sealed.len()) - 1,
            ]);
        }
        places.retain(|at| *at < sealed.len());
        for at in places {
            let mut changed = sealed.clone();
            if let Some(byte) = changed.get_mut(at) {
                *byte ^= 0x01;
            }
            assert!(open(&changed, &key).is_err(), "byte {at}");
        }
        for cut in [1, 16, 17, 1000] {
            let short = sealed.get(..sealed.len() - cut).unwrap_or_default();
            assert!(open(short, &key).is_err(), "cut by {cut}");
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(open(&longer, &key).is_err());
        Ok(())
    }

    /// The same key and plaintext seal differently every time: the salt is
    /// fresh, and with it the key of the frames.
    #[test]
    fn every_sealing_has_its_own_salt() -> Result<()> {
        let key = ViewKey::random();
        let one = seal(b"tree".as_slice(), Vec::new(), &key)?;
        let two = seal(b"tree".as_slice(), Vec::new(), &key)?;
        assert_ne!(
            one.get(MAGIC.len() + 1..HEADER_LEN),
            two.get(MAGIC.len() + 1..HEADER_LEN)
        );
        assert_ne!(one, two);
        assert_eq!(open(&one, &key)?, open(&two, &key)?);
        Ok(())
    }
}
