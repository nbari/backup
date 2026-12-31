//! Keys, credentials and object codecs for backup format 1.
//!
//! - `new`, `keys new`, and `keys new-term` use `FounderRoot::from_words`,
//!   `identity` and `issue_writer`. A host imports with `WriterCredential::parse`
//!   and keeps the current and earlier terms in a checked `KeyFile`.
//! - `recipient --new` uses `Words::generate`, `Root::from_words` and
//!   `Root::recipient_key`. `edit --add-reader/--add-owner` and `--import-wraps`
//!   grant access with `WriterCredential::seal_slot` after the wraps are ready.
//! - `keys rewrap` uses `FounderRoot::rewrap_session` or
//!   `WriterCredential::rewrap_session`, with the recipient key from the
//!   separately supplied recipient string and a matching request fingerprint.
//!   A co-owner supplies a checked `--writer-file` as well as their words.
//! - `edit --remove-recipient` and `--rotate-browse` pass a fresh epoch to
//!   `seal_slot`; removing an owner also uses `issue_writer` or a checked writer
//!   import. `browse-key` uses `WriterCredential::browse_credential` and `to_text`.
//! - To publish, pass the result of `WriterCredential::seal_manifest` to
//!   `head::HeadDraft`. `CatalogCode` formats the image commitment.
//! - Check the pinned marker with `marker::Marker`. Use `head::inspect` for
//!   certificate and tag evidence and candidate admission. An admitted head
//!   still needs destination selection before `manifest::Manifest` opens its
//!   slots and maps. For an exact lookup, parse the user's `CatalogCode` and
//!   use `head::SelectedHead::select_by_exact_code` on the admitted candidate.
//!   Ordinary selection will check the term evidence and destination floors.
//!   Strict operations require a clean admission. Read-only operations must
//!   report any warning carried by a warned head. `BackupKeys::open_session`
//!   opens sessions with the recipient's words. Founder recovery uses
//!   `issue_writer` to start its next term.
//! - Step 8 must handle the founder's read-only marker fallback (format §7 step 1).
//!
//! The public constructors of one-use stream sealers are:
//!
//! - [`hpke::new_export`] draws the export identifier and key for one export body.
//! - [`random::piece_key`] draws a key for one catalog piece.
//! - [`text::WriterCredential::new_manifest`] draws one salt and returns it
//!   with the names and content sealers. Each sealer spends its own key.
//!
//! Sealing consumes the sealer even on failure. Use freshly drawn material
//! for a new sealing attempt. Stored keys and salts are used to open streams.

#![forbid(unsafe_code)]

pub mod chunk;
mod compression;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz;
pub mod head;
mod hkdf;
pub mod hpke;
pub mod image;
pub mod inner_frame;
pub mod kem;
pub mod manifest;
pub mod marker;
pub mod object_name;
pub mod pack;
pub mod padding;
pub mod page_map;
pub(crate) mod piece;
pub mod random;
pub mod sealed_stream;
pub mod sign;
pub mod text;
pub mod tree;
pub mod words;

use std::{fmt, sync::OnceLock};

use sha2::{Digest, Sha256};

/// Format errors contain only a checkpoint, including for secret input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Number,
    Random,
    WordCount,
    UnknownWord,
    Checksum,
    KeyDerivation,
    PublicKey,
    Signature,
    Context,
    Authentication,
    SlotBinding,
    SlotReserved,
    Prefix,
    Base32,
    Suite,
    Binding,
    KeyFile,
    SelfCheck,
    Wire(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Wire(message) => message,
            Self::Length => "invalid length",
            Self::Number => "invalid format number",
            Self::Random => "system randomness unavailable",
            Self::WordCount => "expected 24 recovery words",
            Self::UnknownWord => "unknown recovery word",
            Self::Checksum => "invalid checksum",
            Self::KeyDerivation => "key derivation failed",
            Self::PublicKey => "invalid public key",
            Self::Signature => "invalid signature",
            Self::Context => "invalid signature context",
            Self::Authentication => "wrap authentication failed",
            Self::SlotBinding => "slot binding does not match",
            Self::SlotReserved => "invalid slot reserved bytes",
            Self::Prefix => "invalid text prefix",
            Self::Base32 => "invalid base32 encoding",
            Self::Suite => "unsupported format or suite",
            Self::Binding => "credential binding does not match",
            Self::KeyFile => "invalid key file",
            Self::SelfCheck => "format 1 cryptographic self-check failed on this computer or build",
        })
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Run the format 1 known answers before using keys. The result is cached for
/// the life of the process, including on failure.
///
/// # Errors
/// Reports a failure of the computer or build if any known answer fails.
fn self_check() -> Result<()> {
    static PASSED: OnceLock<bool> = OnceLock::new();
    check_once(&PASSED, || {
        hpke::known_answer()?;
        sign::known_answer()
    })
}

fn check_once(passed: &OnceLock<bool>, check: impl FnOnce() -> Result<()>) -> Result<()> {
    if *passed.get_or_init(|| check().is_ok()) {
        Ok(())
    } else {
        Err(Error::SelfCheck)
    }
}

fn known_bytes<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    let mut decoded = [0; N];
    hex::decode_to_slice(encoded, &mut decoded).map_err(|_| Error::SelfCheck)?;
    Ok(decoded)
}

fn known_digest(actual: &[u8], expected: &str) -> Result<()> {
    if Sha256::digest(actual).as_slice() == known_bytes::<32>(expected)? {
        Ok(())
    } else {
        Err(Error::SelfCheck)
    }
}

fn bytes<const N: usize>(source: &[u8]) -> Result<&[u8; N]> {
    source.try_into().map_err(|_| Error::Length)
}

fn field<const N: usize>(source: &[u8], start: usize) -> Result<&[u8; N]> {
    let end = start.checked_add(N).ok_or(Error::Length)?;
    bytes(source.get(start..end).ok_or(Error::Length)?)
}

// Wiping covers owned buffers. Rust moves can leave stack copies, and the
// libraries leave some temporaries unwiped, including ML-KEM's by-value seed
// and intermediates and ML-DSA's signing randomness.
macro_rules! secret {
    ($visibility:vis $name:ident, $len:literal) => {
        #[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
        $visibility struct $name([u8; $len]);

        impl $name {
            pub(super) fn from_bytes(value: &[u8; $len]) -> Self {
                Self(*value)
            }

            pub(super) fn bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }
    };
}

use secret;

#[cfg(test)]
mod tests;
