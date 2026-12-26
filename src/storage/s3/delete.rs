//! Archival deletes are acknowledged per key and checked against the inventory.

use super::{
    S3Store,
    error::{Kind, Op, S3Error},
    proof_xml::{Field, INVALID_LISTING, check_listing, check_xml},
    protection::{Lock, Period, Retention, RetentionMode},
};
use crate::storage::ObjectKey;
use anyhow::{Result, ensure};
use s3m_core::s3::{
    actions::{DeleteObjects, GetObjectLockConfiguration, ListObjectVersions},
    responses::{DeleteObjectsResult, ErrorResponse, ListVersionsResult, ObjectLockConfiguration},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

const BATCH: &str = "the delete batch";
const UNACKNOWLEDGED: Kind = Kind::Protocol("deletion was not acknowledged");

fn unsupported(code: &str) -> bool {
    matches!(
        code,
        "NotImplemented" | "UnsupportedOperation" | "MethodNotAllowed"
    )
}

// Only prune's proof and archival operations interpret these codes as a
// provider limitation. Ordinary object reads still confirm a 404 by listing.
pub(super) fn prune_error(err: &s3m_core::s3::Error) -> Kind {
    let kind = Kind::of_denial(err);
    let s3m_core::s3::Error::Api(api) = err else {
        return kind;
    };
    match (api.status, kind) {
        (_, Kind::AccessDenied | Kind::NotAccepted(..)) => kind,
        (405 | 501, _) => Kind::Unsupported,
        (400 | 404, _) if err.code().is_some_and(unsupported) => Kind::Unsupported,
        _ => kind,
    }
}

impl S3Store {
    pub(super) async fn remove_batch(&self, keys: &[ObjectKey]) -> Result<()> {
        let outcomes = self.delete_outcomes(keys).await?;
        if let Some((key, kind)) = keys
            .iter()
            .zip(outcomes)
            .find_map(|(key, reason)| reason.map(|kind| (key, kind)))
        {
            if kind == Kind::BucketLock {
                anyhow::bail!("{}: {}", self.label(), self.record_lock(key));
            }
            return Err(self.delete_error(kind).into());
        }
        Ok(())
    }

    pub(super) async fn remove_batch_confirmed(&self, keys: &[ObjectKey]) -> Result<Vec<bool>> {
        Ok(self
            .delete_outcomes(keys)
            .await?
            .into_iter()
            .map(|reason| reason.is_none())
            .collect())
    }

    pub(super) async fn remove_batch_reasons(
        &self,
        keys: &[ObjectKey],
    ) -> Result<Vec<Option<String>>> {
        Ok(self
            .delete_outcomes(keys)
            .await?
            .into_iter()
            .zip(keys)
            .map(|(reason, key)| {
                reason.map(|kind| match kind {
                    Kind::BucketLock => self.record_lock(key),
                    _ => self.delete_error(kind).kind.to_string(),
                })
            })
            .collect())
    }

    fn delete_error(&self, kind: Kind) -> S3Error {
        let kind = if !self.admin && kind == Kind::AccessDenied {
            Kind::DestinationDeleteDenied
        } else {
            kind
        };
        self.error(Op::Delete, BATCH, kind)
    }

    async fn delete_outcomes(&self, keys: &[ObjectKey]) -> Result<Vec<Option<Kind>>> {
        let mut names: Vec<_> = keys
            .iter()
            .filter(|key| !self.locked(key))
            .map(|key| self.name(key))
            .collect();
        names.sort_unstable();
        names.dedup();
        let mut confirmed = vec![Some(UNACKNOWLEDGED); names.len()];
        // Small sparse pages keep each confirmation window around its own key.
        let width = if names.len() <= 4 {
            1
        } else {
            DeleteObjects::MAX_OBJECTS
        };
        for (names, slots) in names.chunks(width).zip(confirmed.chunks_mut(width)) {
            let page = self.remove_page(names).await?;
            slots.copy_from_slice(&page);
        }
        keys.iter()
            .map(|key| {
                if self.locked(key) {
                    return Ok(Some(Kind::BucketLock));
                }
                let name = self.name(key);
                let position = names
                    .binary_search(&name)
                    .map_err(|_| anyhow::anyhow!("missing delete key"))?;
                confirmed
                    .get(position)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("missing delete result"))
            })
            .collect()
    }

    async fn remove_page(&self, names: &[String]) -> Result<Vec<Option<Kind>>> {
        let request = DeleteObjects::new(Vec::new(), false);
        let mut payload =
            String::from(r#"<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#);
        for name in names {
            // Typed keys and checked target prefixes contain no XML delimiters.
            write!(payload, "<Object><Key>{name}</Key></Object>")?;
        }
        payload.push_str("<Quiet>false</Quiet></Delete>");
        // A timed-out POST may have reached the provider. The caller fences
        // the marker and tip again before it can send another batch.
        let xml = match self.xml_response(&request, Some(&payload), false).await {
            Ok((_, xml)) => xml,
            Err(err) if names.len() == 1 && self.policy_error(&err) => {
                return Ok(vec![Some(Kind::BucketLock)]);
            }
            Err(err) => return Err(self.delete_error(prune_error(&err)).into()),
        };
        let (result, versioned) = delete_result(&xml).map_err(|kind| self.delete_error(kind))?;
        let invalid = |why| self.delete_error(Kind::Protocol(why));
        let first = names
            .first()
            .ok_or_else(|| invalid("an empty delete batch"))?;
        let last = names
            .last()
            .ok_or_else(|| invalid("an empty delete batch"))?;
        let mut acknowledged: BTreeSet<_> = BTreeSet::new();
        let mut refused = BTreeMap::new();
        for entry in result.deleted {
            ensure!(
                names.binary_search(&entry.key).is_ok() && acknowledged.insert(entry.key),
                invalid("an unexpected key in the delete result")
            );
        }
        for entry in result.errors {
            ensure!(
                !self.prunes_r2() || entry.version_id.is_none(),
                self.delete_error(Kind::VersionedDelete)
            );
            let kind = match entry.code.as_str() {
                super::r2::LOCKED if self.prunes_r2() => Kind::BucketLock,
                "AccessDenied" => Kind::AccessDenied,
                code if unsupported(code) => Kind::Unsupported,
                _ => Kind::Protocol("the provider reported a per-object deletion error"),
            };
            ensure!(
                names.binary_search(&entry.key).is_ok()
                    && !acknowledged.contains(&entry.key)
                    && refused.insert(entry.key, kind).is_none(),
                invalid("an unexpected key in the delete result")
            );
        }

        if acknowledged.is_empty() && refused.values().any(|kind| *kind == Kind::BucketLock) {
            // No absence is claimed. A listing failure must not obscure
            // the lock, especially on a single journaled canary.
            return Ok(names
                .iter()
                .map(|name| Some(refused.get(name).copied().unwrap_or(UNACKNOWLEDGED)))
                .collect());
        }

        // Start strictly before the first key and read through the last.
        // Typed names are ASCII and always longer than the root.
        let start = first.strip_suffix(|_: char| true).unwrap_or(first);
        // A canary at R2 is outside the archival listing. Never prove
        // its absence with a window in the wrong prefix.
        let prefix = self.root().listing_prefix(first);
        ensure!(last.starts_with(prefix), invalid("mixed delete prefixes"));
        self.list_window(
            prefix,
            self.inner.policy.page,
            &BATCH,
            Some((start, last)),
            |entry| {
                if acknowledged.contains(&entry.key) {
                    return Err(invalid("a deleted key is still listed"));
                }
                Ok(())
            },
        )
        .await?;
        ensure!(!versioned, self.delete_error(Kind::VersionedDelete));
        Ok(names
            .iter()
            .map(|name| {
                (!acknowledged.contains(name))
                    .then(|| refused.get(name).copied().unwrap_or(UNACKNOWLEDGED))
            })
            .collect())
    }

    pub(super) async fn prune_lock(&self) -> Result<Lock, S3Error> {
        let what = "the bucket Object Lock configuration (GetObjectLockConfiguration)";
        let request = GetObjectLockConfiguration::new();
        self.retrying(Op::Get, &what, || async {
            let (status, xml) = self
                .xml_response(&request, None, true)
                .await
                .map_err(|err| prune_error(&err))?;
            prune_lock(status, &xml)
        })
        .await
    }

    /// Whether a complete, ungrouped listing has versions of this canary.
    pub(crate) async fn canary_has_versions(&self, key: &ObjectKey) -> Result<bool> {
        let name = self.name(key);
        let request = ListObjectVersions::new(&name);
        let what = format!("versions of {key} (ListObjectVersions)");
        let page: ListVersionsResult = self
            .retrying(Op::List, &what, || async {
                let (_, xml) = self
                    .xml_response(&request, None, false)
                    .await
                    .map_err(|err| prune_error(&err))?;
                version_page(xml)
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
                && page.versions.iter().all(|version| version.key == name
                    && !version.is_latest
                    && !version.version_id.is_empty())
                && page
                    .delete_markers
                    .iter()
                    .all(|marker| marker.key == name && !marker.version_id.is_empty()),
            "{}: canary version listing is incomplete or does not match the absent canary",
            self.label()
        );
        Ok(!page.versions.is_empty() || !page.delete_markers.is_empty())
    }
}

fn delete_result(xml: &[u8]) -> Result<(DeleteObjectsResult, bool), Kind> {
    let mut versioned = false;
    check_xml(
        xml,
        "DeleteResult",
        &["Deleted", "Error"],
        |parent, name| {
            let version = parent == "Deleted"
                && matches!(name, "VersionId" | "DeleteMarker" | "DeleteMarkerVersionId");
            versioned |= version;
            version
                || matches!(
                    (parent, name),
                    ("DeleteResult", "Deleted" | "Error")
                        | ("Deleted", "Key")
                        | ("Error", "Key" | "VersionId" | "Code" | "Message")
                )
        },
    )?;
    let result =
        quick_xml::de::from_reader(xml).map_err(|_| Kind::Protocol("an invalid delete result"))?;
    Ok((result, versioned))
}

fn prune_lock(status: reqwest::StatusCode, xml: &[u8]) -> Result<Lock, Kind> {
    parse_lock(status, xml, |code| {
        if unsupported(code) {
            Kind::Unsupported
        } else {
            Kind::of_status(404, Some(code))
        }
    })
}

/// The bucket's Object Lock configuration from the answer to
/// `GetObjectLockConfiguration` (`status`, `xml`): off when there is none
/// (404 `ObjectLockConfigurationNotFoundError`) or it says `Disabled` with no
/// rule; on, with its default retention if it has one, when it says
/// `Enabled`. Anything else is an error: its state is not known.
pub(super) fn object_lock(status: reqwest::StatusCode, xml: &[u8]) -> Result<Lock, Kind> {
    parse_lock(status, xml, |code| Kind::of_denial_status(404, Some(code)))
}

fn parse_lock(
    status: reqwest::StatusCode,
    xml: &[u8],
    not_found: fn(&str) -> Kind,
) -> Result<Lock, Kind> {
    let invalid = Kind::Protocol("an invalid Object Lock configuration");
    if status == reqwest::StatusCode::NOT_FOUND {
        check_xml(xml, "Error", &[], |parent, name| {
            parent == "Error"
                && matches!(
                    name,
                    "Code" | "Message" | "Resource" | "RequestId" | "HostId" | "BucketName"
                )
        })?;
        let error: ErrorResponse = quick_xml::de::from_reader(xml).map_err(|_| invalid)?;
        return if error.code == "ObjectLockConfigurationNotFoundError" {
            Ok(Lock::Off)
        } else {
            Err(not_found(&error.code))
        };
    }
    check_xml(
        xml,
        "ObjectLockConfiguration",
        &["Rule", "DefaultRetention"],
        |parent, name| {
            matches!(
                (parent, name),
                ("ObjectLockConfiguration", "ObjectLockEnabled" | "Rule")
                    | ("Rule", "DefaultRetention")
                    | ("DefaultRetention", "Mode" | "Days" | "Years")
            )
        },
    )?;
    let config: ObjectLockConfiguration = quick_xml::de::from_reader(xml).map_err(|_| invalid)?;
    match (config.object_lock_enabled.as_deref(), config.rule) {
        (Some("Disabled"), None) => Ok(Lock::Off),
        (Some("Enabled"), None) => Ok(Lock::On(None)),
        (Some("Enabled"), Some(rule)) => match rule.default_retention {
            None => Ok(Lock::On(None)),
            Some(retention) => {
                let mode = match retention.mode.as_deref() {
                    Some("COMPLIANCE") => RetentionMode::Compliance,
                    Some("GOVERNANCE") => RetentionMode::Governance,
                    _ => return Err(invalid),
                };
                let period = match (retention.days, retention.years) {
                    (Some(days), None) if days > 0 => Period::Days(days),
                    (None, Some(years)) if years > 0 => Period::Years(years),
                    _ => return Err(invalid),
                };
                Ok(Lock::On(Some(Retention { mode, period })))
            }
        },
        _ => Err(Kind::Protocol(
            "Object Lock is enabled or its state is unknown",
        )),
    }
}

fn version_page(mut xml: Vec<u8>) -> Result<ListVersionsResult, Kind> {
    use Field::{Container, Empty, Metadata, Scalar};
    check_listing(&mut xml, "ListVersionsResult", |parent, name| {
        match (parent, name) {
            ("ListVersionsResult", "Version" | "DeleteMarker")
            | ("Version", "Owner" | "RestoreStatus")
            | ("DeleteMarker", "Owner") => Container,
            (
                "ListVersionsResult",
                "Name" | "Prefix" | "MaxKeys" | "IsTruncated" | "KeyMarker" | "VersionIdMarker",
            )
            | (
                "Version",
                "Key" | "VersionId" | "IsLatest" | "Size" | "LastModified" | "ETag"
                | "StorageClass" | "ChecksumAlgorithm" | "ChecksumType",
            )
            | ("DeleteMarker", "Key" | "VersionId" | "IsLatest" | "LastModified") => Scalar,
            ("Version" | "Owner" | "RestoreStatus", _) => Metadata,
            // A complete ungrouped version listing cannot supply a next cursor.
            _ => Empty,
        }
    })?;
    quick_xml::de::from_reader(xml.as_slice()).map_err(|_| INVALID_LISTING)
}

#[cfg(test)]
mod tests {
    use super::super::{
        mock::Reply,
        proof_xml::mixed_content,
        tests::{kind, quick, store, store_with},
    };
    use super::*;
    use crate::storage::{BlobStore, Generation};

    #[test]
    fn key_only_history_allows_only_the_inert_top_level_text() {
        use super::super::proof_xml::{INERT_XML, rejected_listing_fields};
        let start = "<ListVersionsResult><Name>b</Name><MaxKeys>2</MaxKeys>\
                     <IsTruncated>false</IsTruncated>";
        assert!(
            version_page(format!("{start}{INERT_XML}</ListVersionsResult>").into_bytes()).is_ok()
        );
        for field in rejected_listing_fields() {
            assert!(
                version_page(format!("{start}{field}</ListVersionsResult>").into_bytes()).is_err(),
                "{field}"
            );
        }
        let nested = format!("{start}<Version>{INERT_XML}</Version></ListVersionsResult>");
        assert!(version_page(nested.into_bytes()).is_err());
    }

    #[tokio::test]
    async fn aws_versioned_post_is_not_a_key_only_acknowledgement() -> Result<()> {
        // AWS, 2026-12-20. VersionId alone signals a versioned result;
        // there was no DeleteMarker element. Substitute the loopback name.
        let (mock, store) = store().await?;
        let key = ObjectKey::Head(Generation::new(10)?);
        let xml = include_str!("../../../tests/fixtures/s3/aws-delete-version.xml")
            .replace("ci/20261220T214500Z-delete-version/obj", &store.name(&key));
        mock.hook(move |r, _| {
            r.query
                .contains_key("delete")
                .then(|| Reply::new(200).body(xml.clone()).into())
        });
        let result = store.delete_batch(&[key]).await;
        assert_eq!(
            result.as_ref().err().and_then(kind),
            Some(Kind::VersionedDelete)
        );
        Ok(())
    }

    #[test]
    fn s3_xml_delete_proof_refuses_mixed_content() {
        let xml = "<DeleteResult><Deleted><Key>one</Key><DeleteMarker>false</DeleteMarker></Deleted>\
                   <Error><Key>two</Key><Code>AccessDenied</Code></Error></DeleteResult>";
        assert!(delete_result(xml.as_bytes()).is_ok());
        for container in ["DeleteResult", "Deleted", "Error"] {
            for reply in mixed_content(xml, container) {
                assert!(
                    matches!(
                        delete_result(reply.as_bytes()),
                        Err(Kind::Protocol("an invalid S3 proof response"))
                    ),
                    "{reply}"
                );
            }
        }
    }

    #[test]
    fn only_prune_reports_an_unsupported_lock_api_on_404() {
        let xml = b"<Error><Code>NotImplemented</Code></Error>";
        let status = reqwest::StatusCode::NOT_FOUND;
        assert_eq!(object_lock(status, xml), Err(Kind::NotFound));
        assert_eq!(prune_lock(status, xml), Err(Kind::Unsupported));
    }

    #[test]
    fn s3_xml_object_lock_proof_refuses_mixed_content() {
        use reqwest::StatusCode;
        let xml = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
                   <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention>\
                   </Rule></ObjectLockConfiguration>";
        let absent = "<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>";
        assert_eq!(
            prune_lock(StatusCode::NOT_FOUND, absent.as_bytes()),
            Ok(Lock::Off)
        );
        for (status, xml, containers) in [
            (
                StatusCode::OK,
                xml,
                &["ObjectLockConfiguration", "Rule", "DefaultRetention"][..],
            ),
            (StatusCode::NOT_FOUND, absent, &["Error"][..]),
        ] {
            for container in containers {
                for reply in mixed_content(xml, container) {
                    assert_eq!(
                        prune_lock(status, reply.as_bytes()),
                        Err(Kind::Protocol("an invalid S3 proof response")),
                        "{reply}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn s3_xml_versions_proof_refuses_mixed_content() -> Result<()> {
        let (mock, store) = store().await?;
        let key = super::super::tests::pack_key(b"canary");
        let name = store.name(&key);
        let xml = format!(
            "<ListVersionsResult><Name>bucket</Name><Prefix>{name}</Prefix><MaxKeys>1000</MaxKeys>\
             <IsTruncated>false</IsTruncated><Version><Key>{name}</Key><VersionId>old</VersionId>\
             <IsLatest>false</IsLatest><LastModified>2026-12-01T00:00:00Z</LastModified><Size>6</Size>\
             <Owner><ID>id</ID></Owner><RestoreStatus><IsRestoreInProgress>false</IsRestoreInProgress>\
             </RestoreStatus></Version><DeleteMarker><Key>{name}</Key><VersionId>marker</VersionId>\
             </DeleteMarker></ListVersionsResult>"
        );
        for container in [
            "ListVersionsResult",
            "Version",
            "DeleteMarker",
            "Owner",
            "RestoreStatus",
        ] {
            for reply in mixed_content(&xml, container) {
                mock.hook(move |_, _| Some(Reply::new(200).body(reply.clone()).into()));
                let err = store
                    .canary_has_versions(&key)
                    .await
                    .err()
                    .ok_or_else(|| anyhow::anyhow!("accepted mixed content in {container}"))?;
                assert_eq!(kind(&err), Some(INVALID_LISTING));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn s3_xml_aws_and_rustfs_versions() -> Result<()> {
        let (mock, store) = store().await?;
        let key = super::super::tests::pack_key(b"canary");
        let name = store.name(&key);
        let aws = format!(
            // AWS ListObjectVersions prefix example, with the requested bucket and key.
            // https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01">
                <Name>bucket</Name><Prefix>{name}</Prefix><KeyMarker/><VersionIdMarker/>
                <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
                <DeleteMarker><Key>{name}</Key><VersionId>marker</VersionId><IsLatest>true</IsLatest>
                <LastModified>2009-12-10T16:38:11.000Z</LastModified><Owner><ID>owner</ID></Owner>
                </DeleteMarker>
                <Version><Key>{name}</Key><VersionId>old</VersionId><IsLatest>false</IsLatest>
                <LastModified>2009-12-10T16:37:44.000Z</LastModified><ETag>"tag"</ETag>
                <Size>217</Size><Owner><ID>owner</ID></Owner><StorageClass>STANDARD</StorageClass>
                <ProviderInfo><Checksum>value</Checksum></ProviderInfo></Version>
            </ListVersionsResult>"#
        );
        mock.hook(move |_, _| Some(Reply::new(200).body(aws.clone()).into()));
        assert!(store.canary_has_versions(&key).await?);

        // RustFS 1.0.0 returns marker echoes as empty pairs of tags.
        let rustfs = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated>
            <KeyMarker></KeyMarker><MaxKeys>1000</MaxKeys><Name>bucket</Name><Prefix>{name}</Prefix>
            <VersionIdMarker></VersionIdMarker><NextKeyMarker/><NextVersionIdMarker/>
            </ListVersionsResult>"#
        );
        mock.hook(move |_, _| Some(Reply::new(200).body(rustfs.clone()).into()));
        assert!(!store.canary_has_versions(&key).await?);
        Ok(())
    }

    #[tokio::test]
    async fn prune_s3_head_inventory_skips_foreign_names_but_requires_a_readable_listing()
    -> Result<()> {
        use crate::storage::ObjectFamily;
        let (mock, store) = store_with(super::super::Policy { page: 1, ..quick() }).await?;
        let head = ObjectKey::Head(Generation::new(1)?);
        let other = ObjectKey::Head(Generation::new(2)?);
        let prefix = store.root().heads();
        for name in ["01", "1/foreign", "é", "extra"] {
            mock.state()
                .objects
                .insert(format!("{prefix}{name}"), b"foreign".to_vec());
        }
        store.put(&head, b"first").await?;
        store.put(&other, b"second").await?;
        let inventory = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = inventory.clone();
        store
            .inventory(ObjectFamily::Heads, move |entry| {
                output
                    .lock()
                    .map_err(|_| anyhow::anyhow!("inventory log poisoned"))?
                    .push(entry.key);
                Ok(())
            })
            .await?;
        assert_eq!(
            *inventory
                .lock()
                .map_err(|_| anyhow::anyhow!("inventory log poisoned"))?,
            [head, other]
        );
        mock.hook(|request, _| {
            request
                .query
                .contains_key("list-type")
                .then(|| Reply::error(403, "AccessDenied").into())
        });
        assert!(
            store
                .inventory(ObjectFamily::Heads, |_| Ok(()))
                .await
                .is_err()
        );
        Ok(())
    }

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
    async fn a_per_key_denial_preserves_only_the_denied_key() -> Result<()> {
        let (mock, store) = store().await?;
        let keys = [
            ObjectKey::Head(Generation::new(30)?),
            ObjectKey::Head(Generation::new(31)?),
            ObjectKey::Head(Generation::new(32)?),
        ];
        for key in &keys {
            store.put(key, b"head").await?;
        }
        let [first, middle, last] = keys.each_ref().map(|key| store.name(key));
        let denied = middle.clone();
        let denied_in_hook = denied.clone();
        let names = [first, middle, last];
        mock.hook(move |request, state| {
            if !request.query.contains_key("delete") {
                return None;
            }
            let name = names.iter().find(|name| request.body.windows(name.len()).any(|part| part == name.as_bytes()))?;
            let response = if *name == denied_in_hook {
                format!("<DeleteResult><Error><Key>{name}</Key><Code>AccessDenied</Code></Error></DeleteResult>")
            } else {
                state.objects.remove(name);
                format!("<DeleteResult><Deleted><Key>{name}</Key></Deleted></DeleteResult>")
            };
            Some(Reply::new(200).body(response).into())
        });
        assert_eq!(
            store.delete_batch_confirmed(&keys).await?,
            [true, false, true]
        );
        assert!(mock.state().objects.contains_key(&denied));
        Ok(())
    }

    #[tokio::test]
    async fn prune_s3_delete_sorts_and_deduplicates_before_batching() -> Result<()> {
        let (mock, store) = store_with(super::super::Policy { page: 2, ..quick() }).await?;
        let mut keys = Vec::new();
        // Scatter the first batch across the whole range. Leave one live key
        // in each sorted batch window, so an overlapping window costs pages.
        {
            let mut state = mock.state();
            for n in 1000..=3000 {
                if [1250, 1750, 2250, 2750].contains(&n) {
                    state.objects.insert(
                        store.name(&ObjectKey::Head(Generation::new(n)?)),
                        b"keep".to_vec(),
                    );
                } else {
                    keys.push(ObjectKey::Head(Generation::new(n)?));
                }
            }
        }
        keys.sort_by_key(|key| match key {
            ObjectKey::Head(n) => (n.get() % 3, n.get()),
            _ => (0, 0),
        });
        // 1,997 unique names should use two batches despite these repeats.
        keys.extend_from_within(..20);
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
        assert_eq!((deleted, checked), (2, 3));
        assert_eq!(state.objects.len(), 4);
        Ok(())
    }

    #[tokio::test]
    async fn prune_delete_does_not_accept_absence_from_a_list_with_v1_markers() -> Result<()> {
        let (mock, store) = store().await?;
        let key = ObjectKey::Head(Generation::new(10)?);
        store.put(&key, b"live").await?;
        for field in [
            "<NextMarker>more</NextMarker>",
            "<EncodingType>url</EncodingType>",
            "<Delimiter>/</Delimiter>",
        ] {
            let name = store.name(&key);
            mock.hook(move |request, _| {
                if request.query.contains_key("delete") {
                    return Some(Reply::new(200).body(format!(
                        "<DeleteResult><Deleted><Key>{name}</Key></Deleted></DeleteResult>"
                    )).into());
                }
                let start = request.query.get("start-after")?;
                let prefix = request.query.get("prefix")?;
                Some(Reply::new(200).body(format!(
                    "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys>\
                     <KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><StartAfter>{start}</StartAfter>\
                     {field}</ListBucketResult>"
                )).into())
            });
            assert!(
                store
                    .delete_batch(std::slice::from_ref(&key))
                    .await
                    .is_err(),
                "{field}"
            );
            assert_eq!(store.get(&key, None).await?, b"live");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_malformed_time_past_the_window_does_not_confirm_absence() -> Result<()> {
        let (mock, store) = store().await?;
        let key = ObjectKey::Head(Generation::new(10)?);
        store.put(&key, b"live").await?;
        let name = store.name(&key);
        let later = store.name(&ObjectKey::Head(Generation::new(11)?));
        mock.hook(move |request, _| {
            if request.query.contains_key("delete") {
                return Some(Reply::new(200).body(format!(
                    "<DeleteResult><Deleted><Key>{name}</Key></Deleted></DeleteResult>"
                )).into());
            }
            let start = request.query.get("start-after")?;
            let prefix = request.query.get("prefix")?;
            Some(Reply::new(200).body(format!(
                "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys>\
                 <KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><StartAfter>{start}</StartAfter>\
                 <Contents><Key>{later}</Key><LastModified>bad</LastModified><ETag>\"etag\"</ETag><Size>1</Size></Contents>\
                 </ListBucketResult>"
            )).into())
        });
        assert!(
            store
                .delete_batch_confirmed(std::slice::from_ref(&key))
                .await
                .is_err()
        );
        assert_eq!(store.get(&key, None).await?, b"live");
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_archival_post_is_sent_once() -> Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let (mock, store) = store().await?;
        let key = ObjectKey::Head(Generation::new(19)?);
        store.put(&key, b"live").await?;
        let sent = Arc::new(AtomicUsize::new(0));
        let seen = sent.clone();
        mock.hook(move |request, _| {
            request.query.contains_key("delete").then(|| {
                seen.fetch_add(1, Ordering::Relaxed);
                Reply::error(503, "ServiceUnavailable").into()
            })
        });
        assert!(
            store
                .delete_batch_confirmed(std::slice::from_ref(&key))
                .await
                .is_err()
        );
        assert_eq!(sent.load(Ordering::Relaxed), 1);
        assert_eq!(store.get(&key, None).await?, b"live");
        Ok(())
    }

    #[tokio::test]
    async fn two_sparse_deletes_do_not_list_every_live_piece_between_them() -> Result<()> {
        use crate::utils::hash::BlobDigest;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let (mock, store) = store().await?;
        let make = |number: u32| -> Result<ObjectKey> {
            let mut hash = [0; 32];
            hash.get_mut(..4)
                .ok_or_else(|| anyhow::anyhow!("hash prefix"))?
                .copy_from_slice(&number.to_be_bytes());
            Ok(ObjectKey::CatalogPiece(BlobDigest { hash, len: 1 }))
        };
        {
            let mut state = mock.state();
            for number in 0..2100 {
                state
                    .objects
                    .insert(store.name(&make(number)?), b"live".to_vec());
            }
        }
        let first = make(0)?;
        let last = make(2099)?;
        let listed = Arc::new(AtomicUsize::new(0));
        let count = listed.clone();
        let prefix = store.root().as_str().to_owned();
        mock.add_hook(move |request, _| {
            if request
                .query
                .get("start-after")
                .is_some_and(|start| start.starts_with(&prefix) && start.contains("catalog-pieces"))
            {
                count.fetch_add(1, Ordering::Relaxed);
            }
            None
        });
        assert_eq!(
            store.delete_batch_confirmed(&[first, last]).await?,
            [true, true]
        );
        assert_eq!(listed.load(Ordering::Relaxed), 2);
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
            let found = store.canary_has_versions(&key).await;
            if state == "unknown" {
                assert!(found.is_err(), "{state}");
            } else {
                assert!(found?, "{state}");
            }
        }
        mock.hook(|_, _| None);
        assert!(!store.canary_has_versions(&key).await?);
        Ok(())
    }

    #[tokio::test]
    async fn prune_object_lock_must_be_off_or_explicitly_unconfigured() -> Result<()> {
        let (mock, store) = store().await?;
        store.check_prune_bucket(None).await?;
        mock.hook(|request, _| request.query.contains_key("object-lock").then(|| {
            Reply::new(200).body("<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>").into()
        }));
        assert!(store.check_prune_bucket(None).await.is_err());
        mock.hook(|request, _| {
            request
                .query
                .contains_key("object-lock")
                .then(|| Reply::error(404, "NoSuchBucket").into())
        });
        assert!(store.check_prune_bucket(None).await.is_err());
        Ok(())
    }
}
