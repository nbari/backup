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
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Entry {
    pub path: String,
    pub directory: bool,
    pub unreadable: bool,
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
