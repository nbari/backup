//! Archival deletes are acknowledged per key and checked against the inventory.

use super::{
    S3Store,
    error::{Kind, Op},
};
use crate::storage::ObjectKey;
use anyhow::{Result, ensure};
use s3m_core::s3::actions::{
    DeleteObjects, GetObjectLockConfiguration, ListObjectVersions, ObjectIdentifier,
};
use std::collections::BTreeSet;

impl S3Store {
    pub(super) async fn remove_batch(&self, keys: &[ObjectKey]) -> Result<()> {
        for keys in keys.chunks(DeleteObjects::MAX_OBJECTS) {
            self.remove_page(keys).await?;
        }
        Ok(())
    }

    async fn remove_page(&self, keys: &[ObjectKey]) -> Result<()> {
        let names: BTreeSet<_> = keys.iter().map(|key| self.name(key)).collect();
        let what = "the delete batch";
        let request = DeleteObjects::new(
            names
                .iter()
                .map(|key| ObjectIdentifier {
                    key: key.clone(),
                    version_id: None,
                })
                .collect(),
            false,
        );
        let result = self
            .retrying(Op::Delete, &what, || async {
                Ok(request.request(self.s3()).await?)
            })
            .await?;
        let invalid = |why| self.error(Op::Delete, what, Kind::Protocol(why));
        ensure!(
            result.errors.is_empty(),
            invalid("the provider refused a key in the batch")
        );
        let first = names
            .first()
            .ok_or_else(|| invalid("an empty delete batch"))?;
        let last = names
            .last()
            .ok_or_else(|| invalid("an empty delete batch"))?;
        let mut acknowledged: BTreeSet<_> = names.iter().map(String::as_str).collect();
        for entry in result.deleted {
            ensure!(
                acknowledged.remove(entry.key.as_str()),
                invalid("an unexpected key in the delete result")
            );
        }
        ensure!(
            acknowledged.is_empty(),
            invalid("the delete result omitted a key")
        );

        // Start strictly before the first key and read through the last.
        // Keys are ASCII and the first key is always longer than the root.
        let start = first.strip_suffix(|_: char| true).unwrap_or(first);
        self.list_window(
            self.root().as_str(),
            self.inner.policy.page,
            &what,
            Some((start, last)),
            |entry| {
                if names.contains(&entry.key) {
                    return Err(invalid("a deleted key is still listed"));
                }
                Ok(())
            },
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn require_object_lock_off(&self) -> Result<()> {
        let what = "the bucket Object Lock configuration";
        let request = GetObjectLockConfiguration::new();
        self.retrying(Op::Get, &what, || async {
            match request.request(self.s3()).await {
                Ok(config)
                    if config.object_lock_enabled.as_deref() == Some("Disabled")
                        && config.rule.is_none() =>
                {
                    Ok(())
                }
                Err(err)
                    if err.status() == Some(404)
                        && err.code() == Some("ObjectLockConfigurationNotFoundError") =>
                {
                    Ok(())
                }
                Ok(_) => Err(Kind::Protocol(
                    "Object Lock is enabled or its state is unknown",
                )),
                Err(err) => Err(Kind::of(&err)),
            }
        })
        .await?;
        Ok(())
    }

    pub(crate) async fn require_no_versions(&self, key: &ObjectKey) -> Result<()> {
        let name = self.name(key);
        let request = ListObjectVersions::new(&name);
        let page = self
            .retrying(Op::List, key, || async {
                Ok(request.request(self.s3()).await?)
            })
            .await?;
        let blank = |marker: Option<&str>| marker.is_none_or(str::is_empty);
        ensure!(
            page.name == self.inner.bucket
                && page.prefix.as_deref() == Some(name.as_str())
                && page.max_keys == 1000
                && page.key_marker.is_empty()
                && blank(page.version_id_marker.as_deref())
                && !page.is_truncated
                && blank(page.next_key_marker.as_deref())
                && blank(page.next_version_id_marker.as_deref())
                && page.versions.is_empty()
                && page.delete_markers.is_empty(),
            "{}: canary version listing is incomplete or shows remnants",
            self.label()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        mock::Reply,
        tests::{quick, store, store_with},
    };
    use super::*;
    use crate::storage::{BlobStore, Generation};

    #[tokio::test]
    async fn prune_batch_checks_every_key_and_confirms_absence_by_list() -> Result<()> {
        let (mock, store) = store_with(super::super::Policy { page: 2, ..quick() }).await?;
        let first = ObjectKey::Head(Generation::new(10)?);
        let last = ObjectKey::Head(Generation::new(20)?);
        for n in 10..=20 {
            store
                .put(&ObjectKey::Head(Generation::new(n)?), b"head")
                .await?;
        }
        let first_name = store.name(&first);
        let last_name = store.name(&last);
        let keys = [last, first];
        for reply in [
            "<DeleteResult/>".to_owned(),
            format!(
                "<DeleteResult><Error><Key>{last_name}</Key><Code>AccessDenied</Code></Error></DeleteResult>"
            ),
            format!(
                "<DeleteResult><Deleted><Key>{first_name}</Key></Deleted>\
                 <Deleted><Key>{last_name}</Key></Deleted></DeleteResult>"
            ),
        ] {
            mock.hook(move |request, _| {
                request
                    .query
                    .contains_key("delete")
                    .then(|| Reply::new(200).body(reply.clone()).into())
            });
            assert!(store.delete_batch(&keys).await.is_err());
        }
        mock.hook(|request, _| {
            request
                .query
                .contains_key("start-after")
                .then(|| Reply::new(200).body("<ListBucketResult/>").into())
        });
        assert!(store.delete_batch(&keys).await.is_err());
        mock.hook(|_, _| None);
        store.delete_batch(&keys).await?;
        assert!(
            mock.state()
                .log
                .iter()
                .filter(|request| request.contains("start-after"))
                .count()
                > 1
        );
        Ok(())
    }

    #[tokio::test]
    async fn prune_s3_delete_stays_within_the_batch_limit() -> Result<()> {
        let (mock, store) = store().await?;
        let keys = (1..=1001)
            .map(|n| Generation::new(n).map(ObjectKey::Head))
            .collect::<Result<Vec<_>>>()?;
        store.delete_batch(&keys).await?;
        let state = mock.state();
        let deleted = state
            .log
            .iter()
            .filter(|request| request.as_str() == "POST ?delete")
            .count();
        let checked = state
            .log
            .iter()
            .filter(|request| request.contains("start-after"))
            .count();
        assert_eq!((deleted, checked), (2, 2));
        Ok(())
    }

    #[tokio::test]
    async fn prune_canary_version_check_refuses_enabled_suspended_and_unknown_versioning()
    -> Result<()> {
        let (mock, store) = store().await?;
        let key = super::super::tests::pack_key(b"canary");
        let name = store.name(&key);
        for (state, answer) in [
            (
                "enabled",
                format!(
                    "<Version><Key>{name}</Key><VersionId>old</VersionId><IsLatest>false</IsLatest>\
                 <LastModified>2026-12-01T00:00:00Z</LastModified><Size>6</Size></Version>"
                ),
            ),
            (
                "suspended",
                format!(
                    "<DeleteMarker><Key>{name}</Key><VersionId>null</VersionId></DeleteMarker>"
                ),
            ),
            (
                "unknown",
                "<NextKeyMarker>unread</NextKeyMarker>".to_owned(),
            ),
        ] {
            let reply = format!(
                "<ListVersionsResult><Name>{}</Name><Prefix>{name}</Prefix><MaxKeys>1000</MaxKeys>\
                 <IsTruncated>false</IsTruncated>{answer}</ListVersionsResult>",
                super::super::mock::BUCKET
            );
            mock.hook(move |request, _| {
                request
                    .query
                    .contains_key("versions")
                    .then(|| Reply::new(200).body(reply.clone()).into())
            });
            assert!(store.require_no_versions(&key).await.is_err(), "{state}");
        }
        mock.hook(|_, _| None);
        store.require_no_versions(&key).await
    }

    #[tokio::test]
    async fn prune_object_lock_must_be_off_or_explicitly_unconfigured() -> Result<()> {
        let (mock, store) = store().await?;
        store.require_object_lock_off().await?;
        mock.hook(|request, _| request.query.contains_key("object-lock").then(|| {
            Reply::new(200).body("<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>").into()
        }));
        assert!(store.require_object_lock_off().await.is_err());
        mock.hook(|request, _| {
            request
                .query
                .contains_key("object-lock")
                .then(|| Reply::error(404, "NoSuchBucket").into())
        });
        assert!(store.require_object_lock_off().await.is_err());
        Ok(())
    }
}
