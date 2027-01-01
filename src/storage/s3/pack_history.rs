//! Read all versions at one pack name. A marker hides data; it is not
//! evidence that the data behind it is gone.

use super::{S3Store, error::Op, proof_xml::check_listing_proof};
mod read;
use crate::{
    storage::{ObjectKey, spool::Spooled},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, bail, ensure};
use s3m_core::s3::actions::ListObjectVersions;
use serde::Deserialize;
use std::time::Duration;

const UNAVAILABLE: &str = "This provider does not let the program see older versions. The three rights are s3:ListBucketVersions, s3:GetBucketVersioning and s3:GetObjectVersion";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Page {
    name: String,
    prefix: String,
    key_marker: String,
    version_id_marker: String,
    max_keys: u16,
    is_truncated: String,
    next_key_marker: Option<String>,
    next_version_id_marker: Option<String>,
    #[serde(rename = "$value", default)]
    rows: Vec<Row>,
}

#[derive(Deserialize)]
enum Row {
    Version(Item),
    DeleteMarker(Item),
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Item {
    key: String,
    version_id: String,
    is_latest: String,
    last_modified: String,
    size: Option<u64>,
    #[serde(rename = "ETag")]
    tag: Option<String>,
}

impl Row {
    fn item(&self) -> &Item {
        match self {
            Self::Version(item) | Self::DeleteMarker(item) => item,
        }
    }
}

fn decode(mut xml: Vec<u8>) -> Result<Page> {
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
                        | "MaxKeys"
                        | "IsTruncated"
                        | "NextKeyMarker"
                        | "NextVersionIdMarker"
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
    .map_err(|why| anyhow::anyhow!("{why}"))?;
    quick_xml::de::from_reader(xml.as_slice())
        .map_err(|_| anyhow::anyhow!("Invalid pack version listing"))
}

impl Page {
    fn advance(
        self,
        request: &mut ListObjectVersions<'_>,
        bucket: &str,
        name: &str,
    ) -> Result<Vec<Row>> {
        ensure!(
            self.name == bucket
                && self.prefix == name
                && self.max_keys == 1000
                && self.rows.len() <= 1000
                && self.key_marker == request.key_marker.as_deref().unwrap_or_default()
                && self.version_id_marker
                    == request.version_id_marker.as_deref().unwrap_or_default()
                && (request.key_marker.is_none() || !self.rows.is_empty()),
            "Wrong pack version page"
        );
        let mut previous = self.key_marker.as_str();
        for item in self.rows.iter().map(Row::item) {
            ensure!(
                item.key.starts_with(name)
                    && item.key.as_str() >= previous
                    && item.is_latest
                        == if item.key == previous {
                            "false"
                        } else {
                            "true"
                        }
                    && !item.version_id.is_empty()
                    && item.version_id.bytes().all(|b| b.is_ascii_graphic())
                    && item.last_modified.parse::<jiff::Timestamp>().is_ok(),
                "Unknown pack version or ordering"
            );
            previous = &item.key;
        }
        match (
            self.is_truncated.as_str(),
            &self.next_key_marker,
            &self.next_version_id_marker,
        ) {
            ("false", None, None) => {}
            ("true", Some(key), Some(id))
                if self.rows.last().is_some_and(|last| {
                    &last.item().key == key && &last.item().version_id == id
                }) => {}
            _ => bail!("Pack version listing did not end or continue correctly"),
        }
        request.key_marker = self.next_key_marker;
        request.version_id_marker = self.next_version_id_marker;
        Ok(self.rows)
    }
}

impl S3Store {
    async fn never_versioned(&self) -> Result<bool> {
        Ok(*self
            .inner
            .history_proof
            .get_or_try_init(|| async {
                let config = self.versioning().await?;
                anyhow::Ok(config.status.is_none() && config.mfa_delete.is_none())
            })
            .await?)
    }

    pub(crate) async fn undescribed_packs(
        &self,
        known: impl Fn(crate::storage::PackHash) -> Result<bool>,
    ) -> Result<u64> {
        let prefix = self.root().sharded_prefix(crate::storage::PACK_DIR);
        let mut count = 0;
        self.list_window(&prefix, self.inner.policy.page, &"packs", None, |object| {
            let hash = super::names::Root::sharded_hash(&prefix, &object.key)
                .map(crate::storage::PackHash::from_bytes);
            if !hash.map(&known).transpose()?.unwrap_or(false) {
                count += 1;
            }
            anyhow::Ok(())
        })
        .await?;
        Ok(count)
    }

    async fn history_page(
        &self,
        request: &mut ListObjectVersions<'_>,
        key: &ObjectKey,
        name: &str,
    ) -> Result<Option<Vec<Row>>> {
        let first = request.key_marker.is_none();
        let page = match self.xml_response(request, None, false).await {
            Ok((_, xml)) => decode(xml).and_then(|p| p.advance(request, &self.inner.bucket, name)),
            Err(err)
                if matches!(err.status(), Some(400 | 403 | 405 | 501))
                    && !matches!(
                        err.code(),
                        Some("RequestTimeout" | "RequestTimeoutException" | "Timeout")
                    ) =>
            {
                let refused = super::error::Kind::of_denial(&err).refuses_keys()
                    || matches!(err.status(), Some(405 | 501));
                let error = anyhow::Error::from(self.error_of(Op::List, key, &err));
                Err(if refused {
                    error.context(UNAVAILABLE)
                } else {
                    error
                })
            }
            Err(err) => {
                return Err(self.error_of(Op::List, key, &err))
                    .context("Cannot finish the pack version listing");
            }
        };
        match page {
            Ok(rows) => Ok(Some(rows)),
            Err(err) if first => match self.never_versioned().await {
                Ok(true) => Ok(None),
                Ok(false) => Err(err),
                Err(proof) => Err(err)
                    .with_context(|| format!("Could not check bucket versioning: {proof:#}")),
            },
            Err(err) => Err(err).context("Cannot finish the pack version listing"),
        }
    }

    /// Return false when the caller found every chunk and stopped early.
    pub(crate) async fn pack_history(
        &self,
        key: &ObjectKey,
        current: Option<BlobDigest>,
        mut first: impl FnMut(&str) -> Result<bool>,
        mut satisfied: impl FnMut(Option<Spooled>) -> Result<bool>,
    ) -> Result<bool> {
        // R2 keeps one object per name and implements no version listing. The
        // read or the checked absence the caller has is the whole answer.
        if self.prunes_r2() || matches!(self.prune, super::r2::Mode::Jurisdiction) {
            return Ok(true);
        }
        let name = self.name(key);
        let mut request = ListObjectVersions::new(&name);
        let mut issue = None;
        let mut latest = None;
        let mut pages = 0;
        loop {
            pages += 1;
            ensure!(pages <= 1024, "Pack version listing did not finish");
            let Some(rows) = self.history_page(&mut request, key, &name).await? else {
                return Ok(true);
            };
            // Some stores list an unversioned object as its sole null
            // version. The current read suffices only with bucket proof;
            // a suspended bucket can have older versions behind that row.
            if pages == 1
                && request.key_marker.is_none()
                && current.is_some()
                && (rows.is_empty()
                    || matches!(rows.as_slice(),[Row::Version(item)]
                    if item.key==name && item.version_id=="null"))
                && matches!(self.never_versioned().await, Ok(true))
            {
                return Ok(true);
            }
            for row in rows {
                let item = row.item();
                if item.key != name {
                    continue;
                }
                ensure!(first(&item.version_id)?, "Repeated pack version");
                match row {
                    Row::DeleteMarker(_) => {
                        if satisfied(None)? {
                            return Ok(false);
                        }
                    }
                    Row::Version(item) => {
                        let read = tokio::time::timeout(
                            Duration::from_mins(5),
                            self.version_bytes(key, &item),
                        )
                        .await
                        .context("Pack version read timed out")
                        .and_then(std::convert::identity);
                        match read {
                            Ok(blob) => {
                                if item.is_latest == "true" {
                                    latest = Some(blob.digest());
                                }
                                if satisfied(Some(blob))? {
                                    return Ok(false);
                                }
                            }
                            Err(err) => {
                                issue.get_or_insert(err);
                            }
                        }
                    }
                }
            }
            if request.key_marker.is_none() {
                break;
            }
        }
        if let Some(err) = issue {
            return Err(err).context("Cannot read a listed pack version");
        }
        ensure!(
            current == latest,
            "The current pack and its version listing disagree"
        );
        Ok(true)
    }
}
