use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use unicode_normalization::char::decompose_compatible;
use zeroize::{Zeroize, Zeroizing};

use super::random;
use super::text::SecretText;
use super::{Error, Result, field, secret};

const COUNT: usize = 24;
const MAX_WORD_BYTES: usize = 8;

secret!(pub(super) Entropy, 32);
secret!(pub(super) Seed, 64);

/// Holds the entropy of a validated phrase without retaining its spelling.
pub struct Words(Entropy);

pub(crate) fn ascii_space(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0d | 0x20)
}

pub(super) fn english() -> &'static [&'static str] {
    bip39::Language::English.word_list()
}

fn checksum(entropy: &Entropy) -> Result<u8> {
    Zeroizing::new(Sha256::digest(entropy.bytes()))
        .first()
        .copied()
        .ok_or(Error::Checksum)
}

impl Words {
    /// Generate a new recovery phrase.
    ///
    /// # Errors
    /// Returns an error if the operating system cannot supply randomness.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_entropy(random::words()?))
    }

    pub(super) fn from_entropy(entropy: Entropy) -> Self {
        Self(entropy)
    }

    /// Validate a phrase and wipe its owned input buffer.
    ///
    /// # Errors
    /// Refuses unknown words, a wrong count, or a bad checksum.
    pub fn parse(input: SecretText) -> Result<Self> {
        let mut entry = Entry::new();
        for character in input.expose().chars() {
            let mut result = Ok(());
            // Reordering combining marks cannot make a non-ASCII decomposition valid.
            decompose_compatible(character, |part| {
                if result.is_ok() {
                    result = entry.push(part.to_ascii_lowercase());
                }
            });
            result?;
        }
        drop(input);
        entry.finish_word()?;
        if entry.count != COUNT {
            return Err(Error::WordCount);
        }
        let entropy = Entropy::from_bytes(field(&entry.packed, 0)?);
        if bool::from(
            checksum(&entropy)?.ct_eq(&entry.packed.last().copied().ok_or(Error::Checksum)?),
        ) {
            Ok(Self(entropy))
        } else {
            Err(Error::Checksum)
        }
    }

    /// Return a canonical phrase in a buffer that wipes itself when dropped.
    ///
    /// # Errors
    /// Returns an error if the bundled word list is incomplete.
    pub fn to_text(&self) -> Result<SecretText> {
        let mut text = Zeroizing::new(String::with_capacity(COUNT * (MAX_WORD_BYTES + 1) - 1));
        let mut bits = Zeroizing::new(0u32);
        let mut available = 0;
        for byte in self.0.bytes().iter().copied().chain([checksum(&self.0)?]) {
            *bits = (*bits << 8) | u32::from(byte);
            available += 8;
            if available >= 11 {
                available -= 11;
                let index = usize::try_from((*bits >> available) & 0x7ff)
                    .map_err(|_| Error::UnknownWord)?;
                if !text.is_empty() {
                    text.push(' ');
                }
                text.push_str(english().get(index).ok_or(Error::UnknownWord)?);
            }
        }
        Ok(SecretText::from_buffer(text))
    }

    /// Consume the phrase and derive its seed with the empty BIP-39 passphrase.
    ///
    /// # Errors
    /// Returns an error if the bundled word list is incomplete.
    pub(super) fn into_seed(self) -> Result<Seed> {
        let text = self.to_text()?;
        drop(self);
        Ok(derive_seed(text.expose(), b"mnemonic"))
    }
}

pub(super) fn derive_seed(text: &str, salt: &[u8]) -> Seed {
    let mut seed = Zeroizing::new([0; 64]);
    pbkdf2::pbkdf2_hmac::<Sha512>(text.as_bytes(), salt, 2048, seed.as_mut());
    Seed::from_bytes(&seed)
}

#[derive(Zeroize, zeroize::ZeroizeOnDrop)]
struct Entry {
    word: [u8; MAX_WORD_BYTES],
    length: usize,
    count: usize,
    bits: u32,
    available: u32,
    packed: [u8; 33],
    written: usize,
}

impl Entry {
    fn new() -> Self {
        Self {
            word: [0; MAX_WORD_BYTES],
            length: 0,
            count: 0,
            bits: 0,
            available: 0,
            packed: [0; 33],
            written: 0,
        }
    }
    fn push(&mut self, part: char) -> Result<()> {
        let byte = u8::try_from(part).map_err(|_| Error::UnknownWord)?;
        if ascii_space(byte) {
            self.finish_word()
        } else {
            *self.word.get_mut(self.length).ok_or(Error::UnknownWord)? = byte;
            self.length += 1;
            Ok(())
        }
    }

    fn finish_word(&mut self) -> Result<()> {
        if self.length == 0 {
            return Ok(());
        }
        if self.count == COUNT {
            return Err(Error::WordCount);
        }
        let word = self.word.get(..self.length).ok_or(Error::UnknownWord)?;
        let word = std::str::from_utf8(word).map_err(|_| Error::UnknownWord)?;
        let index = english()
            .binary_search(&word)
            .map_err(|_| Error::UnknownWord)?;
        self.word.zeroize();
        self.length = 0;
        self.count += 1;
        self.bits = (self.bits << 11) | u32::try_from(index).map_err(|_| Error::UnknownWord)?;
        self.available += 11;
        while self.available >= 8 {
            self.available -= 8;
            let byte = (self.bits >> self.available) & 0xff;
            *self.packed.get_mut(self.written).ok_or(Error::WordCount)? =
                u8::try_from(byte).map_err(|_| Error::WordCount)?;
            self.written += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
impl Words {
    pub(super) fn entropy_for_test(&self) -> &[u8; 32] {
        self.0.bytes()
    }
}
