//! The two listings of a versioned head namespace. Neither the current
//! tip nor a typed inventory (which skips foreign names) suffices here.

use super::{S3Store, canary::valid_id, error::Op, names::Root, proof_xml::check_listing_proof};
use crate::utils::format::escaped_text;
use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use s3m_core::s3::actions::ListObjectVersions;
use serde::Deserialize;

pub(super) const PAGE_LIMIT: usize = 1024;
const MAX_KEYS: u16 = 1000;

mod archive;
mod boundary;
pub(crate) use archive::Version;
#[cfg(test)]
mod tests;

#[derive(Debug)]
pub(crate) struct VersionDeleteRefused;

impl std::fmt::Display for VersionDeleteRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unconfirmed version delete (HTTP 403)")
    }
}

impl std::error::Error for VersionDeleteRefused {}

pub(crate) struct Head {
    pub id: Option<String>,
    pub name: String,
    pub size: u64,
    pub modified: Timestamp,
    pub etag: String,
}

pub(crate) enum Observation {
    Version(Head),
    Diagnostic { name: String, id: String },
    Current(Head),
}

// request_ordered preserves order but skips unknown entries. Check the raw
// envelope first and require every echo, even the empty initial markers.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Page {
    name: String,
    prefix: String,
    key_marker: String,
    version_id_marker: String,
    next_key_marker: Option<String>,
    next_version_id_marker: Option<String>,
    max_keys: u16,
    is_truncated: String,
    #[serde(rename = "$value", default)]
    entries: Vec<Entry>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
enum Entry {
    Version(Item),
    DeleteMarker(Item),
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct Item {
    key: String,
    version_id: String,
    is_latest: String,
    last_modified: String,
    size: Option<u64>,
    #[serde(rename = "ETag")]
    etag: Option<String>,
    #[serde(rename = "Owner")]
    _owner: Option<Owner>,
    #[serde(rename = "StorageClass")]
    _storage: Option<String>,
    #[serde(rename = "ChecksumAlgorithm")]
    _algorithm: Option<String>,
    #[serde(rename = "ChecksumType")]
    _checksum: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Owner {
    #[serde(rename = "ID")]
    _id: String,
    #[serde(rename = "DisplayName")]
    _name: Option<String>,
}

fn page(mut xml: Vec<u8>) -> Result<Page> {
    check_listing_proof(
        &mut xml,
        "ListVersionsResult",
        &["Version", "DeleteMarker", "Owner"],
        |parent, field| {
            matches!(
                (parent, field),
                (
                    "ListVersionsResult",
                    "Name"
                        | "Prefix"
                        | "KeyMarker"
                        | "VersionIdMarker"
                        | "NextKeyMarker"
                        | "NextVersionIdMarker"
                        | "MaxKeys"
                        | "IsTruncated"
                        | "Version"
                        | "DeleteMarker"
                ) | (
                    "Version" | "DeleteMarker",
                    "Key" | "VersionId" | "IsLatest" | "LastModified" | "Owner"
                ) | (
                    "Version",
                    "Size" | "ETag" | "StorageClass" | "ChecksumAlgorithm" | "ChecksumType"
                ) | ("Owner", "ID" | "DisplayName")
            )
        },
    )
    .map_err(|kind| anyhow::anyhow!("{kind}"))?;
    quick_xml::de::from_reader(xml.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid head history XML"))
}

impl Entry {
    fn item(&self) -> &Item {
        match self {
            Self::Version(item) | Self::DeleteMarker(item) => item,
        }
    }

    fn observation(self, root: &Root) -> Result<Observation> {
        let (item, data) = match self {
            Self::Version(item) => (item, true),
            Self::DeleteMarker(item) => (item, false),
        };
        let key = item.key.as_str();
        let modified = item
            .last_modified
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid head timestamp"))?;
        if root.is_head_delete_probe(key) {
            ensure!(
                !data,
                "data version at diagnostic name {}",
                escaped_text(key)
            );
            Ok(Observation::Diagnostic {
                name: item.key,
                id: item.version_id,
            })
        } else {
            ensure!(
                data && item.is_latest == "true",
                "delete marker or extra version at {}",
                escaped_text(key)
            );
            let name = root
                .head_name(key)
                .map_err(|_| anyhow::anyhow!("unrecognized head name"))?;
            Ok(Observation::Version(Head {
                id: Some(item.version_id),
                name: name.to_string(),
                size: item.size.context("missing head size")?,
                modified,
                etag: item
                    .etag
                    .filter(|tag| super::is_etag(tag))
                    .context("invalid head ETag")?,
            }))
        }
    }
}

// Check the wire order independently of whether the history permits
// reclamation. A key may straddle pages; its first row alone is latest.
enum Purpose {
    Reclaim,
    Archive,
    CancelKeyOnly,
}

struct Listing<'a> {
    bucket: &'a str,
    prefix: &'a str,
    max_keys: u16,
    purpose: Purpose,
}

impl Listing<'_> {
    async fn fetch(
        &self,
        store: &S3Store,
        request: &mut ListObjectVersions<'_>,
    ) -> Result<Vec<Entry>> {
        let (_, xml) = store
            .xml_response(request, None, false)
            .await
            .map_err(|e| store.error(Op::List, "head versions", super::delete::prune_error(&e)))?;
        self.read(xml, request)
    }

    fn read(&self, xml: Vec<u8>, request: &mut ListObjectVersions<'_>) -> Result<Vec<Entry>> {
        let page = page(xml)?;
        ensure!(
            page.name == self.bucket
                && page.prefix == self.prefix
                && page.key_marker == request.key_marker.as_deref().unwrap_or_default()
                && page.version_id_marker
                    == request.version_id_marker.as_deref().unwrap_or_default()
                && page.max_keys == self.max_keys
                && page.entries.len() <= usize::from(self.max_keys),
            "inconsistent head history page"
        );
        ensure!(
            request.key_marker.is_none() || !page.entries.is_empty(),
            "empty head history continuation"
        );
        let mut previous = page.key_marker.as_str();
        for item in page.entries.iter().map(Entry::item) {
            let key = item.key.as_str();
            ensure!(key.starts_with(self.prefix), "foreign head name");
            ensure!(key >= previous, "regressed head name");
            ensure!(
                item.version_id != "null"
                    || matches!(self.purpose, Purpose::CancelKeyOnly)
                    || (matches!(self.purpose, Purpose::Archive) && key == self.prefix),
                "null version ID at {}; inspect history manually",
                escaped_text(key)
            );
            ensure!(
                (valid_id(&item.version_id) || item.version_id == "null")
                    && item.is_latest == if key == previous { "false" } else { "true" },
                "invalid version ID or latest flag at {}",
                escaped_text(key)
            );
            previous = key;
        }
        match (
            page.is_truncated.as_str(),
            &page.next_key_marker,
            &page.next_version_id_marker,
        ) {
            ("true", Some(key), Some(id))
                if page.entries.last().is_some_and(|entry| {
                    let last = entry.item();
                    key == &last.key && id == &last.version_id
                }) => {}
            ("false", None, None) => {}
            _ => bail!("invalid head history continuation"),
        }
        request.key_marker = page.next_key_marker;
        request.version_id_marker = page.next_version_id_marker;
        Ok(page.entries)
    }
}

impl S3Store {
    /// A caller must check unique diagnostic pairs and match every current
    /// object to exactly one version, and discard partial results on error.
    pub(crate) async fn head_history(
        &self,
        mut observe: impl FnMut(Observation) -> Result<()>,
    ) -> Result<()> {
        let prefix = self.root().heads();
        let listing = Listing {
            bucket: &self.inner.bucket,
            prefix: &prefix,
            max_keys: MAX_KEYS,
            purpose: Purpose::Reclaim,
        };
        let mut request = ListObjectVersions::new(&prefix);
        let mut boundary = boundary::Boundary::default();
        for _ in 1..PAGE_LIMIT {
            let entries = listing.fetch(self, &mut request).await?;
            boundary
                .check(self, &entries, request.key_marker.as_deref())
                .await?;
            for entry in entries {
                observe(entry.observation(self.root())?)?;
            }
            if request.key_marker.is_none() {
                return self
                    .current_heads(&prefix, |entry| {
                        observe(Observation::Current(Head {
                            id: None,
                            name: self
                                .root()
                                .head_name(&entry.key)
                                .map_err(|_| anyhow::anyhow!("unrecognized current head name"))?
                                .to_string(),
                            size: entry.size,
                            modified: entry.modified.parse()?,
                            etag: entry.etag,
                        }))
                    })
                    .await;
            }
        }
        bail!("head history page limit reached")
    }
}
