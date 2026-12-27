//! A version listing alone cannot establish current absence, and a HEAD
//! miss alone cannot distinguish absence from a delete marker.

use super::{Lock, RetentionMode, Sample, valid_id};
use crate::storage::s3::{
    error::{Kind, Op},
    proof_xml::{check_listing_proof, check_xml},
    read::{collect, identity},
};
use anyhow::{Result, bail, ensure};
use jiff::Timestamp;
use reqwest::StatusCode;
use s3m_core::s3::{
    RequestOptions,
    actions::{
        Action, GetObject, GetObjectLegalHold, GetObjectRetention, HeadObject, ListObjectVersions,
    },
};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Page {
    name: String,
    prefix: String,
    key_marker: String,
    version_id_marker: String,
    max_keys: u16,
    is_truncated: String,
    #[serde(rename = "$value", default)]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
enum Entry {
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
}

fn history(mut xml: Vec<u8>, bucket: &str, name: &str) -> Result<Option<String>> {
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
    let page: Page = quick_xml::de::from_reader(xml.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid canary history"))?;
    ensure!(
        page.name == bucket
            && page.prefix == name
            && page.key_marker.is_empty()
            && page.version_id_marker.is_empty()
            && page.max_keys == 1000
            && page.is_truncated == "false"
            && page.entries.len() <= 1000,
        "incomplete or foreign canary history"
    );
    let mut last = "";
    let mut seen = HashSet::new();
    let mut found = None;
    for entry in &page.entries {
        let (item, data) = match entry {
            Entry::Version(item) => (item, true),
            Entry::DeleteMarker(item) => (item, false),
        };
        let key = item.key.as_str();
        ensure!(
            key.starts_with(name)
                && key >= last
                && item.is_latest == if key == last { "false" } else { "true" }
                && item.size.is_some() == data
                && valid_id(&item.version_id)
                && seen.insert((key, &item.version_id))
                && item.last_modified.parse::<Timestamp>().is_ok(),
            "invalid canary history"
        );
        if key == name {
            ensure!(
                found.is_none() && data && item.size == Some(16),
                "unexpected canary version or delete marker; inspect history manually"
            );
            found = Some(item.version_id.clone());
        }
        last = key;
    }
    Ok(found)
}

impl Sample {
    pub async fn inventory(&self) -> Result<Option<String>> {
        let name = self.name();
        let request = ListObjectVersions::new(&name);
        let (_, xml) = self
            .store
            .xml_response(&request, None, false)
            .await
            .map_err(|e| self.store.error_of(Op::List, &self.key, &e))?;
        let id = history(xml, &self.store.inner.bucket, &name)?;
        let at = (self.store.clock)();
        let current = HeadObject::new(&name, None)
            .answer(self.store.s3())
            .await
            .map_err(|e| self.store.error_of(Op::Head, &self.key, &e))?;
        if let Some(skew) = crate::storage::s3::read::head_clock_skew(at, &current) {
            let mut err = self.store.error(Op::Head, &self.key, Kind::AccessDenied);
            err.clock_skew = Some(skew);
            bail!(err);
        }
        ensure!(
            !current.headers.contains_key("x-amz-delete-marker")
                && current.headers.get("x-amz-version-id") == id.as_ref(),
            "current canary disagrees with history"
        );
        let Some(id) = id else {
            ensure!(
                current.status == 404 && !self.store.listed_exactly(&self.key, &name).await?,
                "canary absence not confirmed"
            );
            return Ok(None);
        };
        ensure!(current.status == 200, "current canary not confirmed");
        let mut response = GetObject::new(&name, Some(id.clone()))
            .request(self.store.s3(), &RequestOptions::new())
            .await
            .map_err(|e| self.store.error_of(Op::Get, &self.key, &e))?;
        ensure!(
            !response.headers().contains_key("x-amz-delete-marker")
                && response
                    .headers()
                    .get_all("x-amz-version-id")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([id.as_bytes()]),
            "wrong canary version returned"
        );
        let error = |kind| self.store.error(Op::Get, &self.key, kind);
        identity(&response).map_err(error)?;
        let bytes = collect(&mut response, self.blob.digest().len)
            .await
            .map_err(error)?;
        ensure!(
            Some(bytes.as_slice()) == self.blob.in_memory(),
            "foreign canary bytes"
        );
        Ok(Some(id))
    }

    pub async fn check_locks(&self, id: &str, dates: &[i64]) -> Result<()> {
        if self.binding.lock == Lock::Off {
            return Ok(());
        }
        let (hold, retention) = self.store.version_locks(&self.key, id).await?;
        ensure!(!hold, "canary legal hold is active");
        match retention {
            Some((mode, date)) => ensure!(
                self.short_lock()
                    && mode == RetentionMode::Compliance
                    && date == Timestamp::from_second(date.as_second())?
                    && dates.contains(&date.as_second()),
                "unexpected canary retention"
            ),
            None if self.short_lock() => bail!("missing canary COMPLIANCE retention"),
            None => {}
        }
        Ok(())
    }
}

impl super::S3Store {
    async fn metadata(
        &self,
        key: &super::ObjectKey,
        action: &impl Action,
    ) -> Result<Option<Vec<u8>>> {
        // Decode every allowed scalar so duplicates and malformed text are
        // refused even in HostId, which the bucket error reader skips.
        #[derive(Deserialize)]
        struct LockError {
            #[serde(rename = "Code")]
            code: String,
            #[serde(rename = "Message")]
            _message: Option<String>,
            #[serde(rename = "RequestId")]
            _request_id: Option<String>,
            #[serde(rename = "HostId")]
            _host_id: Option<String>,
        }

        let (status, xml) = self
            .xml_response(action, None, true)
            .await
            .map_err(|e| self.error_of(Op::Get, key, &e))?;
        if status == StatusCode::OK {
            return Ok(Some(xml));
        }
        check_xml(&xml, "Error", &[], |parent, name| {
            parent == "Error" && matches!(name, "Code" | "Message" | "RequestId" | "HostId")
        })
        .map_err(|kind| self.error(Op::Get, key, kind))?;
        let error: LockError = quick_xml::de::from_reader(xml.as_slice())
            .map_err(|_| anyhow::anyhow!("unconfirmed version lock metadata"))?;
        ensure!(
            status == StatusCode::NOT_FOUND && error.code == "NoSuchObjectLockConfiguration",
            "unconfirmed version lock metadata"
        );
        Ok(None)
    }

    /// Legal hold and fixed retention (COMPLIANCE or GOVERNANCE).
    pub(crate) async fn version_locks(
        &self,
        key: &super::ObjectKey,
        id: &str,
    ) -> Result<(bool, Option<(RetentionMode, Timestamp)>)> {
        ensure!(valid_id(id), "invalid version ID");
        let name = self.name(key);
        let retention = self
            .metadata(key, &GetObjectRetention::new(&name, Some(id.to_owned())))
            .await?;
        let hold = self
            .metadata(key, &GetObjectLegalHold::new(&name, Some(id.to_owned())))
            .await?;
        let active = if let Some(xml) = hold {
            #[derive(Deserialize)]
            struct Hold {
                #[serde(rename = "Status")]
                status: String,
            }
            check_xml(&xml, "LegalHold", &[], |p, n| {
                p == "LegalHold" && n == "Status"
            })
            .map_err(|kind| self.error(Op::Get, key, kind))?;
            let hold: Hold = quick_xml::de::from_reader(xml.as_slice())
                .map_err(|_| anyhow::anyhow!("invalid legal hold"))?;
            match hold.status.as_str() {
                "ON" => true,
                "OFF" => false,
                _ => bail!("unknown legal hold"),
            }
        } else {
            false
        };
        let until = match retention {
            Some(xml) => {
                #[derive(Deserialize)]
                #[serde(rename_all = "PascalCase")]
                struct Retention {
                    mode: String,
                    retain_until_date: String,
                }
                check_xml(&xml, "Retention", &[], |p, n| {
                    p == "Retention" && matches!(n, "Mode" | "RetainUntilDate")
                })
                .map_err(|kind| self.error(Op::Get, key, kind))?;
                let r: Retention = quick_xml::de::from_reader(xml.as_slice())
                    .map_err(|_| anyhow::anyhow!("invalid retention"))?;
                let mode = match r.mode.as_str() {
                    "COMPLIANCE" => RetentionMode::Compliance,
                    "GOVERNANCE" => RetentionMode::Governance,
                    _ => bail!("unsupported retention mode"),
                };
                ensure!(
                    r.retain_until_date.ends_with('Z')
                        && r.retain_until_date.as_bytes().get(10) == Some(&b'T'),
                    "unsupported version retention"
                );
                let date = r
                    .retain_until_date
                    .parse::<Timestamp>()
                    .map_err(|_| anyhow::anyhow!("invalid retention date"))?;
                Some((mode, date))
            }
            None => None,
        };
        Ok((active, until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::s3::proof_xml::{INERT_XML, rejected_listing_fields};

    #[test]
    fn canary_history_allows_only_the_inert_top_level_text() -> Result<()> {
        let start = "<ListVersionsResult><Name>b</Name><Prefix>canary</Prefix><KeyMarker/>\
                     <VersionIdMarker/><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>";
        let xml = |field: &str| format!("{start}{field}</ListVersionsResult>").into_bytes();
        assert_eq!(history(xml(INERT_XML), "b", "canary")?, None);
        for field in rejected_listing_fields() {
            assert!(history(xml(&field), "b", "canary").is_err(), "{field}");
        }
        let version = "<Version><Key>canary</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest>\
                       <LastModified>2026-12-20T00:00:00Z</LastModified><Size>16</Size></Version>";
        assert_eq!(history(xml(version), "b", "canary")?.as_deref(), Some("v1"));
        let nested = version.replace("</Version>", &format!("{INERT_XML}</Version>"));
        assert!(history(xml(&nested), "b", "canary").is_err());
        Ok(())
    }
}
