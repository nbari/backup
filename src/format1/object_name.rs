//! Canonical namespace-relative object locators.

use std::fmt;

use super::{
    Error, Result, bytes,
    tree::{Generation, Term, TermSalt},
};

/// The directory for a term, with the eight-byte mark of its full salt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermDirectory {
    pub term: Term,
    salt_mark: [u8; 8],
}

impl TermDirectory {
    #[must_use]
    pub fn new(term: Term, salt: &TermSalt) -> Self {
        Self {
            term,
            salt_mark: salt_mark(salt.as_bytes()),
        }
    }

    /// Parse the namespace-relative directory without a trailing slash.
    ///
    /// # Errors
    /// Refuses noncanonical text and terms outside the format bounds.
    pub fn parse(name: &str) -> Result<Self> {
        let body = name
            .strip_prefix("heads/")
            .ok_or(Error::Wire("head path"))?;
        let (term, mark) = body.split_once('-').ok_or(Error::Wire("head path"))?;
        Ok(Self {
            term: Term::new(decimal(term, 10)?)?,
            salt_mark: parse_hex(mark)?,
        })
    }
}

impl fmt::Display for TermDirectory {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "heads/{:010}-{}",
            self.term.get(),
            hex::encode(self.salt_mark)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadName {
    pub directory: TermDirectory,
    pub generation: Generation,
}

impl HeadName {
    #[must_use]
    pub fn new(term: Term, salt: &TermSalt, generation: Generation) -> Self {
        Self {
            directory: TermDirectory::new(term, salt),
            generation,
        }
    }

    /// # Errors
    /// Refuses noncanonical text and numbers outside the format bounds.
    pub fn parse(name: &str) -> Result<Self> {
        let (directory, generation) = name.rsplit_once('/').ok_or(Error::Wire("head path"))?;
        Ok(Self {
            directory: TermDirectory::parse(directory)?,
            generation: Generation::new(decimal(generation, 20)?)?,
        })
    }
}

impl fmt::Display for HeadName {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}/{:020}", self.directory, self.generation.get())
    }
}

// The head's path check precedes its field bounds, even for invalid numbers.
pub(super) fn matches_head(name: &str, term: u32, salt: &[u8; 32], generation: u64) -> bool {
    name.len() == 54
        && name
            == format!(
                "heads/{term:010}-{}/{generation:020}",
                hex::encode(salt_mark(salt))
            )
}

fn salt_mark(salt: &[u8]) -> [u8; 8] {
    let digest = blake3::hash(salt);
    let (prefix, _) = digest.as_bytes().split_at(8);
    let mut mark = [0; 8];
    mark.copy_from_slice(prefix);
    mark
}

fn decimal<T: std::str::FromStr>(input: &str, length: usize) -> Result<T> {
    if input.len() != length || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Wire("head path"));
    }
    input.parse().map_err(|_| Error::Wire("head path"))
}

fn parse_hex<const N: usize>(input: &str) -> Result<[u8; N]> {
    if input.len() != 2 * N
        || !input
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Wire("object name"));
    }
    let mut decoded = [0; N];
    hex::decode_to_slice(input, &mut decoded).map_err(|_| Error::Wire("object name"))?;
    Ok(decoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveObject {
    Manifest,
    Piece,
    Pack,
}

impl ArchiveObject {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Manifest => "catalog-manifests",
            Self::Piece => "catalog-pieces",
            Self::Pack => "packs",
        }
    }

    #[must_use]
    pub fn name(self, hash: blake3::Hash) -> ArchiveName {
        ArchiveName {
            object: self,
            hash,
            canary: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveName {
    object: ArchiveObject,
    hash: blake3::Hash,
    canary: bool,
}

impl ArchiveName {
    #[must_use]
    pub fn canary(hash: blake3::Hash) -> Self {
        Self {
            object: ArchiveObject::Pack,
            hash,
            canary: true,
        }
    }

    /// # Errors
    /// Refuses unknown prefixes, mis-sharded hashes and noncanonical text.
    pub fn parse(input: &str) -> Result<Self> {
        let bad_name = Error::Wire("object name");
        let (prefix, rest) = input.split_once('/').ok_or(Error::Wire("object name"))?;
        let (shard, body) = rest.split_once('/').ok_or(Error::Wire("object name"))?;
        let object = match prefix {
            "catalog-manifests" => ArchiveObject::Manifest,
            "catalog-pieces" => ArchiveObject::Piece,
            "packs" => ArchiveObject::Pack,
            _ => return Err(bad_name),
        };
        let (encoded, canary) = match body.strip_suffix(".canary") {
            Some(hash) if object == ArchiveObject::Pack => (hash, true),
            Some(_) => return Err(bad_name),
            None => (body, false),
        };
        let hash = blake3::Hash::from_bytes(parse_hex(encoded)?);
        if bytes::<2>(shard.as_bytes())?
            != encoded.as_bytes().first_chunk::<2>().ok_or(Error::Length)?
        {
            return Err(bad_name);
        }
        Ok(Self {
            object,
            hash,
            canary,
        })
    }

    #[must_use]
    pub fn hash(self) -> blake3::Hash {
        self.hash
    }

    #[must_use]
    pub fn object(self) -> ArchiveObject {
        self.object
    }

    #[must_use]
    pub fn is_canary(self) -> bool {
        self.canary
    }

    #[must_use]
    pub fn matches_bytes(self, stored: &[u8]) -> bool {
        (!self.canary || stored.len() == 16) && self.hash == blake3::hash(stored)
    }
}

impl fmt::Display for ArchiveName {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hash = self.hash.to_hex();
        let shard = hash.as_str().get(..2).ok_or(fmt::Error)?;
        let suffix = if self.canary { ".canary" } else { "" };
        write!(out, "{}/{shard}/{hash}{suffix}", self.object.prefix())
    }
}
