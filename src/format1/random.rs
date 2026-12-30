use zeroize::Zeroizing;

use super::tree::{Canary, DestinationId, KeyIdent, ManifestSalt, PackSalt, TermSalt};
use super::words::Entropy;
use super::{Error, Result, bytes, hkdf, secret};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    TermSalt,
    DestinationId,
    ManifestSalt,
    PackSalt,
    PackPadding,
    Canary,
    Session,
    PackKeyId,
    PieceKey,
    Export,
    Encapsulation,
    Words,
}

impl Kind {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::TermSalt => b"term salt",
            Self::DestinationId => b"destination id",
            Self::ManifestSalt => b"manifest salt",
            Self::PackSalt => b"pack salt",
            Self::PackPadding => b"pack padding",
            Self::Canary => b"canary",
            Self::Session => b"session",
            Self::PackKeyId => b"pack key id",
            Self::PieceKey => b"piece key",
            Self::Export => b"export",
            Self::Encapsulation => b"encapsulation",
            Self::Words => b"words",
        }
    }

    #[cfg(test)]
    const fn output_len(self) -> usize {
        match self {
            Self::DestinationId | Self::PackSalt | Self::Canary | Self::PackKeyId => 16,
            Self::TermSalt
            | Self::ManifestSalt
            | Self::PackPadding
            | Self::PieceKey
            | Self::Words => 32,
            Self::Session | Self::Export => 48,
            Self::Encapsulation => 64,
        }
    }

    const fn input_len(self) -> usize {
        match self {
            Self::Encapsulation => 64,
            _ => 32,
        }
    }
}

secret!(pub PackPadding, 32);
secret!(pub(super) SessionMaterial, 48);
secret!(pub(super) ExportMaterial, 48);
secret!(pub(super) EncapsulationCoins, 64);

/// A random key for a catalog piece.
///
/// ```
/// # use backup::format1::{random::manifest_salt, tree::ManifestSalt};
/// # fn store_salt(_: ManifestSalt) {}
/// # fn store() -> Result<(), backup::format1::Error> {
/// store_salt(manifest_salt()?);
/// # Ok(())
/// # }
/// ```
///
/// ```compile_fail,E0308
/// # use backup::format1::{random::piece_key, tree::ManifestSalt};
/// # fn store_salt(_: ManifestSalt) {}
/// # fn store() -> Result<(), backup::format1::Error> {
/// store_salt(piece_key()?);
/// # Ok(())
/// # }
/// ```
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct PieceKey([u8; 32]);

impl PieceKey {
    /// Read a key from a piece record in an authenticated manifest.
    ///
    /// # Errors
    /// Refuses a value of the wrong length.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self(*bytes(input)?))
    }

    /// Borrow the key to seal a catalog piece.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl PackPadding {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes()
    }
}

macro_rules! draw_value {
    ($visibility:vis, $method:ident, $kind:ident, $type:ident, $constructor:ident) => {
        /// # Errors
        /// Returns an error if system randomness or expansion fails.
        $visibility fn $method() -> Result<$type> {
            Ok($type::$constructor(&*draw(Kind::$kind)?))
        }
    };
}

draw_value!(pub, pack_padding, PackPadding, PackPadding, from_bytes);
draw_value!(pub(super), session, Session, SessionMaterial, from_bytes);
draw_value!(pub(super), export, Export, ExportMaterial, from_bytes);
draw_value!(pub(super), encapsulation, Encapsulation, EncapsulationCoins, from_bytes);
draw_value!(pub(super), words, Words, Entropy, from_bytes);

macro_rules! draw_public_value {
    ($method:ident, $kind:ident, $type:ident, $len:literal) => {
        /// # Errors
        /// Returns an error if system randomness or expansion fails.
        pub fn $method() -> Result<$type> {
            $type::parse(draw::<$len>(Kind::$kind)?.as_ref())
        }
    };
}

draw_public_value!(term_salt, TermSalt, TermSalt, 32);
draw_public_value!(destination_id, DestinationId, DestinationId, 16);
draw_public_value!(manifest_salt, ManifestSalt, ManifestSalt, 32);
draw_public_value!(pack_salt, PackSalt, PackSalt, 16);
draw_public_value!(canary, Canary, Canary, 16);
draw_public_value!(pack_key_id, PackKeyId, KeyIdent, 16);

/// # Errors
/// Returns an error if system randomness or expansion fails.
pub fn piece_key() -> Result<PieceKey> {
    Ok(PieceKey(*draw(Kind::PieceKey)?))
}

fn draw<const N: usize>(kind: Kind) -> Result<Zeroizing<[u8; N]>> {
    let mut output = Zeroizing::new([0; N]);
    draw_from(kind, output.as_mut(), |buffer| {
        getrandom::fill(buffer).map_err(|_| Error::Random)
    })?;
    Ok(output)
}

fn draw_from(
    kind: Kind,
    output: &mut [u8],
    system: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<()> {
    let mut input = Zeroizing::new([0; 64]);
    let input = input.get_mut(..kind.input_len()).ok_or(Error::Length)?;
    system(input)?;
    hkdf::expand(input, &[b"backup 1 random ", kind.label()], output)
}

#[cfg(test)]
pub(super) fn draw_for_test(kind: Kind, input: &[u8]) -> Result<Vec<u8>> {
    let mut output = vec![0; kind.output_len()];
    draw_from(kind, &mut output, |buffer| {
        if buffer.len() != input.len() {
            return Err(Error::Length);
        }
        buffer.copy_from_slice(input);
        Ok(())
    })?;
    Ok(output)
}
