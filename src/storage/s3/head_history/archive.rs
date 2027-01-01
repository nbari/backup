//! A complete exact-name proof. Suffix neighbours are checked, never selected.
use super::{Entry, ListObjectVersions, Listing, MAX_KEYS, Purpose, S3Store};
use crate::storage::{
    ObjectKey,
    s3::{
        error::{Kind, Op},
        is_etag,
        read::{collect, identity, meta},
    },
};
use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use reqwest::StatusCode;
use s3m_core::s3::{
    RequestOptions,
    actions::{Action, DeleteObject, GetObject, HeadObject},
    request, tools,
};
use std::{collections::HashSet, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Version {
    key: ObjectKey,
    pub id: String,
    pub modified: Timestamp,
    size: u64,
    etag: String,
}

impl S3Store {
    async fn archive_history(&self, key: &ObjectKey, purpose: Purpose) -> Result<Vec<Entry>> {
        ensure!(
            !self.prunes_r2()
                && matches!(
                    key,
                    ObjectKey::Format1Head(_)
                        | ObjectKey::Pack(..)
                        | ObjectKey::CatalogPiece(_)
                        | ObjectKey::CatalogManifest(_)
                ),
            "not a versioned archive name"
        );
        let name = self.name(key);
        if matches!(key, ObjectKey::Format1Head(_)) {
            self.root().head_name(&name)?;
        }
        let listing = Listing {
            bucket: &self.inner.bucket,
            prefix: &name,
            max_keys: MAX_KEYS,
            purpose,
        };
        let mut request = ListObjectVersions::new(&name);
        let entries = listing.fetch(self, &mut request).await?;
        ensure!(request.key_marker.is_none(), "truncated version history");
        let mut seen = HashSet::new();
        for entry in &entries {
            let data = matches!(entry, Entry::Version(_));
            let item = entry.item();
            ensure!(
                item.size.is_some() == data
                    && item.etag.is_some() == data
                    && item.etag.as_deref().is_none_or(is_etag)
                    && item.last_modified.parse::<Timestamp>().is_ok()
                    && seen.insert((&item.key, &item.version_id)),
                "inconsistent version history"
            );
        }
        Ok(entries)
    }

    /// A key-only send bound no ID. Even a null version or a marker is
    /// compatible with cancellation, never with permission to delete.
    pub(crate) async fn check_key_only_history(&self, key: &ObjectKey) -> Result<()> {
        self.archive_history(key, Purpose::CancelKeyOnly).await?;
        Ok(())
    }

    pub(crate) async fn archive_version(&self, key: &ObjectKey) -> Result<Option<Version>> {
        let name = self.name(key);
        let mut found = None;
        for entry in self.archive_history(key, Purpose::Archive).await? {
            let data = matches!(entry, Entry::Version(_));
            let item = match entry {
                Entry::Version(v) | Entry::DeleteMarker(v) => v,
            };
            if item.key == name {
                let reason = if item.version_id == "null" {
                    "null version ID"
                } else if !data || found.is_some() || item.is_latest != "true" {
                    "extra version or delete marker"
                } else {
                    ""
                };
                if !reason.is_empty() {
                    let advice = if matches!(key, ObjectKey::Pack(..)) {
                        "inspect history manually; once all versions and markers at this name \
                         are removed by hand, the next prune settles the retiring pack"
                    } else {
                        "inspect history manually"
                    };
                    bail!("{reason}; {advice}");
                }
                found = Some(Version {
                    key: key.clone(),
                    id: item.version_id,
                    size: item.size.context("missing size")?,
                    etag: item.etag.context("missing ETag")?,
                    modified: item.last_modified.parse()?,
                });
            }
        }
        let listed = self.exact_entry(key, &name).await?;
        let at = (self.clock)();
        let current = HeadObject::new(&name, None)
            .without_checksum()
            .answer(self.s3())
            .await
            .map_err(|e| self.error_of(Op::Head, key, &e))?;
        if let Some(skew) = crate::storage::s3::read::head_clock_skew(at, &current) {
            let mut err = self.error(Op::Head, key, Kind::AccessDenied);
            err.clock_skew = Some(skew);
            bail!(err);
        }
        ensure!(
            matches!(current.status, 200 | 404),
            self.error(
                Op::Head,
                key,
                Kind::Protocol("cannot read current version metadata")
            )
        );
        ensure!(
            !current.headers.contains_key("x-amz-delete-marker")
                && current.headers.get("x-amz-version-id") == found.as_ref().map(|v| &v.id),
            "current version disagrees with history"
        );
        if let Some(v) = &found {
            let item = listed.context("current version missing from listing")?;
            ensure!(
                current.status == 200
                    && meta(&current.headers).is_ok_and(|m| m.size == v.size)
                    && current.headers.get("etag") == Some(&v.etag)
                    && item.etag == v.etag
                    && item.size == v.size
                    && item.modified.parse::<Timestamp>()? == v.modified,
                "inconsistent current metadata"
            );
        } else {
            ensure!(
                current.status == 404 && listed.is_none(),
                "ordinary absence not proved"
            );
        }
        Ok(found)
    }

    /// Return only bounded head bytes for authentication by the engine.
    /// Content-named objects are hashed in one streaming pass.
    pub(crate) async fn check_version_bytes(
        &self,
        version: &Version,
        head_limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        let key = &version.key;
        let digest = match key {
            ObjectKey::Format1Head(_) => {
                ensure!(version.size <= u64::try_from(head_limit)?, "oversized head");
                None
            }
            ObjectKey::Pack(hash, len) => Some((*hash.as_bytes(), *len)),
            ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d) => Some((d.hash, d.len)),
            _ => bail!("not an archival key"),
        };
        ensure!(
            digest.is_none_or(|(_, size)| size == version.size),
            "wrong archive size"
        );
        let error = |kind| self.error(Op::Get, key, kind);
        let mut response = GetObject::new(&self.name(key), Some(version.id.clone()))
            .request(self.s3(), &RequestOptions::new())
            .await
            .map_err(|e| self.error(Op::Get, key, Kind::of_denial(&e)))?;
        let headers = response.headers();
        ensure!(
            response.status() == StatusCode::OK
                && !headers.contains_key("content-range")
                && !headers.contains_key("x-amz-delete-marker")
                && headers
                    .get_all("x-amz-version-id")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([version.id.as_bytes()])
                && headers
                    .get_all("etag")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([version.etag.as_bytes()]),
            "wrong qualified object"
        );
        identity(&response).map_err(error)?;
        let Some((hash, mut remaining)) = digest else {
            return Ok(Some(
                collect(&mut response, version.size).await.map_err(error)?,
            ));
        };
        let mut hasher = blake3::Hasher::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("version read interrupted"))?
        {
            remaining = remaining
                .checked_sub(u64::try_from(chunk.len())?)
                .context("version too long")?;
            hasher.update(&chunk);
        }
        ensure!(
            remaining == 0 && hasher.finalize().as_bytes() == &hash,
            "archive digest mismatch"
        );
        Ok(None)
    }

    pub(crate) async fn delete_version(&self, version: &Version) -> Result<()> {
        self.delete_data_version(&version.key, &version.id).await
    }

    /// An acknowledgement, not proof of absence: AWS echoes even an
    /// unissued ID. Neither the archive nor the canary deletes markers.
    pub(in crate::storage::s3) async fn delete_data_version(
        &self,
        key: &ObjectKey,
        id: &str,
    ) -> Result<()> {
        ensure!(
            super::valid_id(id) && !self.prunes_r2(),
            "invalid version delete"
        );
        let name = self.name(key);
        let action = DeleteObject::new(&name).version_id(Some(id.to_owned()));
        let (url, headers) = action
            .sign(self.s3(), &tools::sha256_digest(""), None, None)
            .map_err(|e| self.error_of(Op::Delete, key, &e))?;
        let send = request::request(
            self.s3().client(),
            url,
            reqwest::Method::DELETE,
            &headers,
            None,
            None,
            None,
        );
        let response = tokio::time::timeout(Duration::from_mins(5), send)
            .await?
            .map_err(|e| self.error(Op::Delete, key, Kind::of_denial(&e)))?;
        if response.status() == StatusCode::FORBIDDEN {
            return Err(super::VersionDeleteRefused.into());
        }
        let headers = response.headers();
        ensure!(
            response.status() == StatusCode::NO_CONTENT
                && headers
                    .get_all("x-amz-version-id")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([id.as_bytes()])
                && (!headers.contains_key("x-amz-delete-marker")
                    || headers.get_all("x-amz-delete-marker").iter().eq(["false"]))
                && !headers.contains_key("transfer-encoding")
                && (!headers.contains_key("content-length")
                    || headers.get_all("content-length").iter().eq(["0"])),
            "unconfirmed version delete (HTTP {})",
            response.status().as_u16()
        );
        Ok(())
    }
}
