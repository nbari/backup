use super::{Item, ObjectKey, Op, S3Store, Spooled};
use crate::storage::s3::{is_etag, read::identity};
use anyhow::{Context, Result, bail, ensure};
use s3m_core::s3::{RequestOptions, actions::GetObject};

impl S3Store {
    /// Bind the read to the listed version. Keep only the prefix that can
    /// hold recorded encodings, even if this version is much longer.
    pub(super) async fn version_bytes(&self, key: &ObjectKey, item: &Item) -> Result<Spooled> {
        let ObjectKey::Pack(_, limit) = key else {
            bail!("Expected a pack")
        };
        let mut remaining = item.size.context("Pack version has no length")?;
        let tag = item
            .tag
            .as_deref()
            .filter(|t| is_etag(t) && !t.starts_with("W/"))
            .context("Pack version has no reliable tag")?;
        let mut response = GetObject::new(&self.name(key), Some(item.version_id.clone()))
            .request(self.s3(), &RequestOptions::new())
            .await
            .map_err(|err| {
                let denied = crate::storage::s3::error::Kind::of_denial(&err).refuses_keys();
                let error = anyhow::Error::from(self.error_of(Op::Get, key, &err));
                if denied {
                    error.context(super::UNAVAILABLE)
                } else {
                    error
                }
            })?;
        let headers = response.headers();
        ensure!(
            response.status() == reqwest::StatusCode::OK
                && !headers.contains_key("content-range")
                && !headers.contains_key("x-amz-delete-marker")
                && headers
                    .get_all("x-amz-version-id")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([item.version_id.as_bytes()])
                && headers
                    .get_all("etag")
                    .iter()
                    .map(reqwest::header::HeaderValue::as_bytes)
                    .eq([tag.as_bytes()]),
            "The response does not identify the requested pack version"
        );
        identity(&response).map_err(|kind| self.error(Op::Get, key, kind))?;
        let mut bytes = Vec::new();
        let limit = usize::try_from(*limit)?;
        while let Some(part) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("Interrupted pack version read"))?
        {
            remaining = remaining
                .checked_sub(u64::try_from(part.len())?)
                .context("Pack version is too long")?;
            let keep = part.len().min(limit - bytes.len());
            bytes.extend_from_slice(part.get(..keep).context("Short pack version")?);
        }
        ensure!(remaining == 0, "Short pack version");
        Ok(Spooled::of(bytes))
    }
}
