//! A publication's catalog code, shared by every destination that holds it.

use super::hash::derived;
use crate::storage::Generation;
use anyhow::{Result, anyhow};
use std::fmt;

const PREFIX: &str = "backup-catalog-";
const FINGERPRINT: &str = "backup 2026-12-29 catalog code v1";
const CHECK: &str = "backup 2026-12-29 catalog code check v1";
const FINGERPRINT_LEN: usize = 16;
const CHECK_LEN: usize = 4;

/// The generation and fingerprint of a published catalog.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CatalogCode {
    generation: Generation,
    fingerprint: [u8; FINGERPRINT_LEN],
}

impl CatalogCode {
    /// Make a code from an authenticated head. The 128-bit fingerprint
    /// protects against making a second catalog to fit a code already noted.
    #[must_use]
    pub fn of(generation: Generation, image_commitment: &[u8; 32]) -> Self {
        Self {
            generation,
            fingerprint: derived(
                FINGERPRINT,
                &[&generation.get().to_be_bytes(), image_commitment],
            ),
        }
    }

    /// Read the code as printed, also accepting surrounding whitespace and
    /// uppercase hexadecimal digits.
    ///
    /// # Errors
    /// A malformed code or one whose typing check fails is refused without
    /// quoting the text that was given.
    pub fn parse(text: &str) -> Result<Self> {
        Self::decode(text).ok_or_else(|| {
            anyhow!("Catalog code has a typing error. Copy the whole backup-catalog- code again")
        })
    }

    fn decode(text: &str) -> Option<Self> {
        let (number, text) = text.trim().strip_prefix(PREFIX)?.split_once('-')?;
        let generation = Generation::from_name(number).ok()?;
        let mut bytes = [0; FINGERPRINT_LEN + CHECK_LEN];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        let (fingerprint, check) = bytes.split_first_chunk::<FINGERPRINT_LEN>()?;
        let code = Self {
            generation,
            fingerprint: *fingerprint,
        };
        (code.check().as_slice() == check).then_some(code)
    }

    /// The generation named by the code.
    #[must_use]
    pub const fn generation(self) -> Generation {
        self.generation
    }

    fn check(self) -> [u8; CHECK_LEN] {
        derived(
            CHECK,
            &[&self.generation.get().to_be_bytes(), &self.fingerprint],
        )
    }
}

impl fmt::Display for CatalogCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{}-{}{}",
            self.generation,
            hex::encode(self.fingerprint),
            hex::encode(self.check())
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "backup-catalog-1-ed6ec6e49afdde5a7dc031b8201a114abf8fdf3b";

    #[test]
    fn catalog_code_vectors() -> Result<()> {
        for (number, image, text) in [
            (1, [0; 32], FIRST),
            (
                0x0102_0304_0506_0708,
                [0xa5; 32],
                "backup-catalog-72623859790382856-ae9d96d843607cb3d99dd5155a74ba1eb3dca81b",
            ),
            (
                Generation::MAX,
                [0xff; 32],
                "backup-catalog-9223372036854775807-9da1a44e89177e538da04864349bb34926cc5fbb",
            ),
        ] {
            let code = CatalogCode::of(Generation::new(number)?, &image);
            assert_eq!(code.to_string(), text);
            assert_eq!(CatalogCode::parse(text)?, code);
        }
        assert_eq!(
            CatalogCode::parse(" \tbackup-catalog-1-ED6EC6E49aFDDE5A7DC031B8201A114ABF8FDF3B\n")?,
            CatalogCode::parse(FIRST)?
        );
        Ok(())
    }

    #[test]
    fn catalog_code_typing_errors() -> Result<()> {
        for altered in [
            FIRST.replacen("-1-", "-2-", 1),
            FIRST.replacen("-1-", "-01-", 1),
            FIRST.replacen("-1-", "-0-", 1),
            FIRST.replacen("-1-", "-+1-", 1),
            FIRST.replacen("-1-", "-9223372036854775808-", 1),
            FIRST.replacen("ed6", "fd6", 1),
            FIRST.replacen("df3b", "df3c", 1),
            FIRST.replacen("df3b", "df3g", 1),
            FIRST.replacen("df3b", "df3", 1),
            FIRST.replacen("df3b", "df 3b", 1),
            FIRST.replacen("backup", "Backup", 1),
            "backup-ref-0011".into(),
        ] {
            let error = CatalogCode::parse(&altered)
                .err()
                .ok_or_else(|| anyhow!("accepted a mistyped catalog code"))?
                .to_string();
            assert!(error.contains("typing error"), "{error}");
            assert!(!error.contains(&altered), "{error}");
        }
        Ok(())
    }
}
