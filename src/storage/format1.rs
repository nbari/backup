//! Safe locators and bounded listing windows for format 1.

use std::{collections::BTreeSet, path::Path};

use anyhow::{Result, ensure};

use super::{Namespace, Store};
use crate::{
    format1::{object_name::HeadName, sign::BackupId},
    utils::format::escaped_path,
};

impl Namespace {
    /// The namespace named by the first 16 bytes of the pinned backup ID.
    #[must_use]
    pub fn format1(backup: &BackupId) -> Self {
        Self(backup.namespace())
    }

    pub(crate) fn format1_listed(name: String) -> Result<Self> {
        ensure!(namespace_name(&name), "Invalid backup namespace");
        Ok(Self(name))
    }
}

/// A relative object key in the head namespace.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct HeadPath(String);

impl From<HeadName> for HeadPath {
    fn from(name: HeadName) -> Self {
        Self(name.to_string())
    }
}

impl HeadPath {
    pub(crate) fn listed(path: String) -> Result<Self> {
        ensure!(
            path.strip_prefix("heads/").is_some_and(|rest| {
                let name = rest.strip_suffix('/').unwrap_or(rest);
                rest.is_empty()
                    || name.split('/').all(|part| {
                        !part.is_empty() && part != "." && part != ".." && !part.contains('\0')
                    })
            }),
            "Cannot read {}",
            escaped_path(Path::new(&path))
        );
        Ok(Self(path))
    }

    pub(super) fn components(&self) -> (Vec<String>, String) {
        let (directory, name) = self.0.rsplit_once('/').unwrap_or_default();
        (
            directory.split('/').map(str::to_owned).collect(),
            name.to_owned(),
        )
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn printable(&self) -> String {
        escaped_path(Path::new(&self.0))
    }
}

/// An immediate entry. A bucket prefix and an object may share one name.
#[derive(Clone)]
pub(crate) struct Entry {
    pub path: String,
    pub directory: bool,
    pub unreadable: bool,
    pub stamp: Option<Stamp>,
}

/// What a bucket listing shows of the bytes at a name: the strong tag, size
/// and time. Two equal stamps of one name stand for the same bytes. A file has
/// none: not every filesystem shows a change time that a write cannot keep.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Stamp {
    pub tag: String,
    pub size: u64,
    pub modified: String,
}

impl Stamp {
    /// Whether a read after the listing of `len` bytes, answered with `tag`,
    /// was of these bytes. An object replaced since has another stamp in the next listing.
    pub(crate) fn read_as(&self, len: u64, tag: Option<&str>) -> bool {
        self.size == len && tag.and_then(super::s3::strong_tag) == Some(self.tag.as_str())
    }
}

// The order, and so the place in a walk, never depends on the stamp.
impl Entry {
    fn place(&self) -> (&str, bool, bool) {
        (&self.path, self.directory, self.unreadable)
    }
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.place() == other.place()
    }
}

impl Eq for Entry {}

impl PartialOrd for Entry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Entry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.place().cmp(&other.place())
    }
}

pub(super) struct Window<'a> {
    before: Option<&'a Entry>,
    entries: BTreeSet<Entry>,
    limit: usize,
}

impl<'a> Window<'a> {
    pub(super) fn new(before: Option<&'a Entry>, limit: usize) -> Self {
        Self {
            before,
            entries: BTreeSet::new(),
            limit,
        }
    }

    pub(super) fn add(&mut self, entry: Entry) {
        if self.before.is_none_or(|before| &entry < before) {
            self.entries.insert(entry);
            if self.entries.len() > self.limit {
                self.entries.pop_first();
            }
        }
    }

    pub(super) fn finish(self) -> Vec<Entry> {
        self.entries.into_iter().rev().collect()
    }
}

impl Store {
    pub(crate) async fn format1_entries(
        &self,
        prefix: &str,
        before: Option<&Entry>,
        limit: usize,
    ) -> Result<Vec<Entry>> {
        match self {
            Self::Local(store) => store.format1_entries(prefix, before, limit).await,
            Self::S3(store) => store.format1_entries(prefix, before, limit).await,
        }
    }

    pub(crate) async fn format1_namespace_exists(&self) -> Result<bool> {
        match self {
            Self::Local(store) => store.format1_namespace_exists().await,
            Self::S3(store) => store.format1_namespace_exists().await,
        }
    }

    pub(crate) async fn format1_namespaces(
        &self,
        before: Option<&Entry>,
        limit: usize,
    ) -> Result<Vec<Entry>> {
        match self {
            Self::Local(store) => store.format1_namespaces(before, limit).await,
            Self::S3(store) => store.format1_namespaces(before, limit).await,
        }
    }
}

pub(crate) fn namespace_name(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
