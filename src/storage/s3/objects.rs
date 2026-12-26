//! The store as a [`BlobStore`]: the listings of numbered objects and packs,
//! the sweep of stopped uploads, and deletes, beside the reads and writes of
//! `read`, `write` and `multipart`.

use super::{
    S3Store,
    error::{Kind, Op},
    proof_xml::{Field, INVALID_LISTING, check_listing},
};
use crate::storage::{
    BlobStore, CatalogObjects, Generation, InventoryEntry, ObjectFamily, ObjectKey, ObjectMeta,
    PACK_DIR, PackHash, pack_listing, spool::Spooled,
};
use crate::utils::hash::BlobDigest;
use anyhow::Result;
use s3m_core::s3::{
    actions::{AbortMultipartUpload, DeleteObject, ListMultipartUploads},
    responses::ListMultipartUploadsResult,
};
use std::{collections::HashSet, fmt, io::Write, ops::Range};

/// What a listing is of, in a message.
struct Listing(&'static str);

impl fmt::Display for Listing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl S3Store {
    async fn list_sharded(&self, dir: &'static str) -> Result<Vec<BlobDigest>> {
        let mut found = Vec::new();
        let prefix = self.root().sharded_prefix(dir);
        self.list(&prefix, self.inner.policy.page, &Listing(dir), |entry| {
            if let Some(hash) = super::names::Root::sharded_hash(&prefix, &entry.key) {
                found.push(BlobDigest {
                    hash,
                    len: entry.size,
                });
            }
            Ok(())
        })
        .await?;
        Ok(found)
    }
}

impl BlobStore for S3Store {
    async fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
        super::write::replaceable(key)?;
        self.replace(key, &Spooled::of(bytes.to_vec())).await
    }

    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        self.read(key, range).await
    }

    async fn get_small(&self, key: &ObjectKey, lengths: &[u64]) -> Result<Vec<u8>> {
        self.read_all(key, Some(lengths)).await
    }

    async fn get_range_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
        sink: W,
    ) -> Result<W> {
        self.read_range_into(key, range, sink).await
    }

    async fn put_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        self.replace(key, blob).await
    }

    async fn get_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        self.read_whole_into(key, len, sink).await
    }

    async fn get_whole_tagged_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        self.read_whole_tagged_into(key, len, sink).await
    }

    async fn get_whole_for_encodings<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        self.read_for_encodings(key, len, sink).await
    }

    async fn get_complete_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        self.read_complete_into(key, sink).await
    }

    async fn confirms_other(&self, key: &ObjectKey, len: u64, tag: Option<String>) -> Result<bool> {
        Ok(self.listed_as(key, len, tag.as_deref()).await?)
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        Ok(self.look(key).await?)
    }

    async fn list_packs(&self) -> Result<Vec<(PackHash, ObjectMeta)>> {
        Ok(self
            .list_sharded(PACK_DIR)
            .await?
            .into_iter()
            .map(pack_listing)
            .collect())
    }

    async fn list_catalog_objects(&self, kind: CatalogObjects) -> Result<Vec<BlobDigest>> {
        self.list_sharded(kind.directory()).await
    }

    async fn create_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        self.create(key, blob).await
    }

    /// The provider answers a read only from an object it has committed.
    fn complete_read_confirms_durable(&self) -> bool {
        true
    }

    async fn highest(&self) -> Result<Option<Generation>> {
        let what = Listing("the heads");
        let root = self.root();
        let mut highest = None;
        self.list(&root.heads(), self.inner.policy.page, &what, |entry| {
            let generation = root.generation(&entry.key).map_err(|_| {
                self.error(
                    Op::List,
                    &what,
                    Kind::Protocol("a name that is not a generation where only generations are"),
                )
            })?;
            highest = highest.max(Some(generation));
            Ok(())
        })
        .await?;
        Ok(highest)
    }

    /// Abort every multipart upload of an object this store names: under the
    /// one-writer rule (the backup's lock), each is a write of this backup that
    /// stopped. Then delete the probes that were left. `idle` is for a disk's
    /// temporary files, and not needed here. A page is acted on only once it
    /// is known to answer its request.
    ///
    /// Neither is a right the routine keys need: a refused abort or probe
    /// delete ends that part of the sweep without an error, with a debug
    /// line. An R2 lock is per name: leave that item and try the rest.
    async fn sweep_exclusive(&self, _idle: std::time::Duration) -> Result<usize> {
        let mut aborted = self.abort_stopped_uploads(self.root().as_str()).await?;
        if self.prunes_r2() {
            aborted += self.abort_stopped_uploads(&self.root().probes()).await?;
        }
        Ok(aborted + self.delete_left_probes().await?)
    }

    async fn inventory(
        &self,
        family: ObjectFamily,
        mut visit: impl FnMut(InventoryEntry) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let prefix = self.root().sharded_prefix(family.directory());
        self.list_window(
            &prefix,
            self.inner.policy.page,
            &Listing(family.directory()),
            None,
            |entry| {
                let name = if matches!(family, ObjectFamily::Heads) {
                    entry.key.strip_prefix(&prefix)
                } else {
                    super::names::Root::sharded_hash(&prefix, &entry.key)
                        .and_then(|_| entry.key.rsplit('/').next())
                };
                if let Some(key) = name.and_then(|name| family.key(name, entry.size)) {
                    let modified = entry.modified.parse().map_err(|_| {
                        self.error(
                            Op::List,
                            &key,
                            Kind::Protocol("an invalid modification time"),
                        )
                    })?;
                    visit(InventoryEntry {
                        key,
                        size: entry.size,
                        modified,
                    })?;
                }
                Ok(())
            },
        )
        .await
    }

    async fn head_names(
        &self,
        mut visit: impl FnMut(Option<Generation>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let prefix = self.root().sharded_prefix("heads");
        self.list_names(
            &prefix,
            self.inner.policy.page,
            &Listing("heads"),
            |entry| {
                visit(
                    entry
                        .key
                        .strip_prefix(&prefix)
                        .and_then(|name| Generation::from_name(name).ok()),
                )
            },
        )
        .await
    }

    async fn delete_batch(&self, keys: &[ObjectKey]) -> Result<()> {
        self.remove_batch(keys).await
    }

    async fn delete_batch_confirmed(&self, keys: &[ObjectKey]) -> Result<Vec<bool>> {
        self.remove_batch_confirmed(keys).await
    }

    async fn delete_batch_reasons(&self, keys: &[ObjectKey]) -> Result<Vec<Option<String>>> {
        self.remove_batch_reasons(keys).await
    }

    async fn delete(&self, key: &ObjectKey) -> Result<()> {
        let name = self.name(key);
        let request = DeleteObject::new(&name);
        let deleted = self
            .retrying(Op::Delete, key, || async {
                match request.request(self.s3()).await {
                    Ok(_) => Ok(true),
                    Err(err) if err.status() == Some(404) && err.code() == Some("NoSuchKey") => {
                        Ok(false)
                    }
                    Err(err) => Err(Kind::of(&err)),
                }
            })
            .await?;
        tracing::debug!(destination = %self.label(), %key, deleted, "deleted");
        Ok(())
    }
}

impl S3Store {
    /// Abort the stopped uploads of this backup (see `sweep_exclusive`).
    /// Gives how many were.
    async fn abort_stopped_uploads(&self, prefix: &str) -> Result<usize> {
        let what = Listing("the uploads");
        let root = self.root();
        let page_size = self.inner.policy.page;
        let mut request = ListMultipartUploads::new(Some(page_size.to_string()));
        request.prefix = Some(prefix.to_owned());
        let mut seen = HashSet::new();
        let mut listed = HashSet::new();
        let mut aborted = 0;
        loop {
            let page = self
                .retrying(Op::List, &what, || async {
                    self.uploads_listing(&request).await
                })
                .await?;
            let next = uploads_page(
                &request,
                &page,
                &self.inner.bucket,
                page_size,
                &mut seen,
                &mut listed,
            )
            .map_err(|problem| self.error(Op::List, &what, Kind::Protocol(problem)))?;
            for upload in page.upload.unwrap_or_default() {
                if !root.is_ours(&upload.key) {
                    continue;
                }
                let abort = AbortMultipartUpload::new(&upload.key, &upload.upload_id);
                let done = self
                    .retrying(Op::Abort, &what, || async {
                        abort
                            .request_if_open(self.s3())
                            .await
                            .map_err(|err| self.sweep_error(&err))
                    })
                    .await;
                match done {
                    Ok(()) => aborted += 1,
                    Err(err) if err.kind == Kind::BucketLock => {
                        tracing::debug!(destination = %self.label(), key = %upload.key,
                            "R2 bucket lock: stopped upload left in place");
                    }
                    Err(err) if err.kind.refuses_keys() => {
                        tracing::debug!(
                            destination = %self.label(),
                            "aborts are not granted: stopped uploads stay for the lifecycle rule"
                        );
                        return Ok(aborted);
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            match next {
                None => break,
                Some((key, id)) => {
                    (request.key_marker, request.upload_id_marker) = (Some(key), Some(id));
                }
            }
        }
        Ok(aborted)
    }

    /// Delete the probes of an enrollment or admission that could not be
    /// deleted then. Gives how many were.
    async fn delete_left_probes(&self) -> Result<usize> {
        let root = self.root();
        let mut probes = Vec::new();
        let page_size = self.inner.policy.page;
        self.list(&root.probes(), page_size, &Listing("the probes"), |entry| {
            if root.is_probe(&entry.key) {
                probes.push(entry.key);
            }
            Ok(())
        })
        .await?;
        let mut deleted = 0;
        for name in probes {
            let request = DeleteObject::new(&name);
            let done = self
                .retrying(Op::Delete, &Listing("a probe"), || async {
                    // A probe that is not there is done; a bucket that is
                    // not there is an error.
                    match request.request(self.s3()).await {
                        Ok(_) => Ok(()),
                        Err(err) => match self.sweep_error(&err) {
                            Kind::NotFound => Ok(()),
                            kind => Err(kind),
                        },
                    }
                })
                .await;
            match done {
                Ok(()) => deleted += 1,
                Err(err) if err.kind == Kind::BucketLock => {
                    tracing::debug!(destination = %self.label(), key = %name,
                        "R2 bucket lock: probe left in place");
                }
                Err(err) if err.kind.refuses_keys() => {
                    tracing::debug!(
                        destination = %self.label(),
                        "probe deletes are not granted: the probes stay for the lifecycle rule"
                    );
                    break;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(deleted)
    }

    fn sweep_error(&self, err: &s3m_core::s3::Error) -> Kind {
        if self.policy_error(err) {
            Kind::BucketLock
        } else {
            Kind::of_denial(err)
        }
    }

    async fn uploads_listing(
        &self,
        request: &ListMultipartUploads,
    ) -> Result<ListMultipartUploadsResult, Kind> {
        let (_, xml) = self.xml_response(request, None, false).await?;
        uploads_xml(xml)
    }

    /// Settle multipart uploads at the journaled name after a stopped proof.
    pub(crate) async fn settle_canary_uploads(&self, key: &ObjectKey) -> Result<()> {
        let name = self.name(key);
        let page_size = self.inner.policy.page;
        let mut request = ListMultipartUploads::new(Some(page_size.to_string()));
        request.prefix = Some(name.clone());
        let page = self
            .retrying(Op::List, key, || async {
                self.uploads_listing(&request).await
            })
            .await?;
        let next = uploads_page(
            &request,
            &page,
            &self.inner.bucket,
            page_size,
            &mut HashSet::new(),
            &mut HashSet::new(),
        )
        .map_err(|why| self.error(Op::List, key, Kind::Protocol(why)))?;
        if next.is_some() {
            return Err(self
                .error(
                    Op::List,
                    key,
                    Kind::Protocol("an incomplete canary upload listing"),
                )
                .into());
        }
        for upload in page.upload.unwrap_or_default() {
            if upload.key == name {
                let abort = AbortMultipartUpload::new(&name, &upload.upload_id);
                self.retrying(Op::Abort, key, || async {
                    abort
                        .request_if_open(self.s3())
                        .await
                        .map_err(|err| self.challenge_error(&name, &err))
                })
                .await?;
            }
        }
        Ok(())
    }
}

fn uploads_xml(mut xml: Vec<u8>) -> Result<ListMultipartUploadsResult, Kind> {
    use Field::{Container, Empty, Metadata, Scalar, Truncated};
    check_listing(
        &mut xml,
        "ListMultipartUploadsResult",
        |parent, name| match (parent, name) {
            // `uploads_page` checks NextKeyMarker and NextUploadIdMarker
            // against the uploads listed: a final page may name its last
            // upload in them, as AWS does.
            (
                "ListMultipartUploadsResult",
                "Bucket" | "Prefix" | "MaxUploads" | "KeyMarker" | "UploadIdMarker"
                | "NextKeyMarker" | "NextUploadIdMarker",
            )
            | ("Upload", "Key" | "UploadId" | "Initiated" | "StorageClass") => Scalar,
            ("ListMultipartUploadsResult", "IsTruncated") => Truncated,
            ("ListMultipartUploadsResult", "Upload") | ("Upload", "Initiator" | "Owner") => {
                Container
            }
            // An upload's other fields are metadata providers add to, as
            // AWS does with ChecksumAlgorithm, ChecksumType and VersionId.
            ("Upload" | "Initiator" | "Owner", _) => Metadata,
            _ => Empty,
        },
    )?;
    quick_xml::de::from_reader(xml.as_slice()).map_err(|_| INVALID_LISTING)
}

/// Whether `page` answers `request`, a listing of the uploads of `bucket`
/// with pages of `page_size`: the bucket, the prefix, the page size and the
/// markers it was asked for, the uploads under the prefix, and when it is
/// cut short the last upload it gave as the markers to go on from, not
/// given before (in `seen`); and each upload once across the pages (in
/// `listed`). Gives them.
fn uploads_page(
    request: &ListMultipartUploads,
    page: &ListMultipartUploadsResult,
    bucket: &str,
    page_size: u32,
    seen: &mut HashSet<(String, String)>,
    listed: &mut HashSet<(String, String)>,
) -> Result<Option<(String, String)>, &'static str> {
    let echoes = |sent: &Option<String>, given: &Option<String>| match sent {
        Some(sent) => given.as_ref() == Some(sent),
        None => given.as_deref().is_none_or(|given| given.trim().is_empty()),
    };
    if page.bucket != bucket
        || page.prefix != request.prefix
        || !echoes(&request.key_marker, &page.key_marker)
        || !echoes(&request.upload_id_marker, &page.upload_id_marker)
    {
        return Err("a listing of uploads that answers another request");
    }
    let uploads = page.upload.as_deref().unwrap_or_default();
    // Each upload once, across the pages, and each with an id: an upload
    // given twice would be counted twice and leave another one in place.
    if uploads.iter().any(|upload| {
        upload.upload_id.trim().is_empty()
            || !listed.insert((upload.key.clone(), upload.upload_id.clone()))
    }) {
        return Err("a listing of uploads that gives an upload twice, or one without an id");
    }
    let page_size = usize::try_from(page_size).unwrap_or(usize::MAX);
    if page.max_uploads != page_size {
        return Err("a listing of uploads with another page size");
    }
    if uploads.len() > page_size
        || uploads.iter().any(|upload| {
            !request
                .prefix
                .as_deref()
                .is_some_and(|prefix| upload.key.starts_with(prefix))
        })
    {
        return Err("a listing of uploads with uploads that were not asked for");
    }
    let last = uploads
        .last()
        .map(|upload| (upload.key.as_str(), upload.upload_id.as_str()));
    if !page.is_truncated {
        // A final page's markers, when it gives them, name its last upload
        // and nothing beyond it.
        // Absent or empty only: a marker of spaces names something else.
        let blank = |marker: &Option<String>| marker.as_deref().is_none_or(str::is_empty);
        return match (&page.next_key_marker, &page.next_upload_id_marker) {
            (key, id) if blank(key) && blank(id) => Ok(None),
            (Some(key), Some(id)) if last == Some((key.as_str(), id.as_str())) => Ok(None),
            _ => Err("a final listing of uploads that names more"),
        };
    }
    // A page cut short goes on from the last upload it gave, and from
    // nowhere it went on from before: nothing is skipped, nothing repeats.
    match (&page.next_key_marker, &page.next_upload_id_marker) {
        (Some(key), Some(id))
            if !key.trim().is_empty()
                && !id.trim().is_empty()
                && last == Some((key.as_str(), id.as_str()))
                && seen.insert((key.clone(), id.clone())) =>
        {
            Ok(Some((key.clone(), id.clone())))
        }
        _ => Err("a listing of uploads cut short without a way on"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_upload_sweep_checks_every_page_with_an_inert_field() -> anyhow::Result<()> {
        use super::super::{
            proof_xml::{INERT_XML, rejected_listing_fields},
            tests::{quick, store_with},
        };
        let (mock, store) = store_with(super::super::Policy { page: 1, ..quick() }).await?;
        for i in 0..3 {
            let name = store.root().probe(i);
            store.start(&name, &name, false).await?;
        }
        let root = "ListMultipartUploadsResult";
        let close = format!("</{root}>");
        mock.hook(move |request, state| {
            request.query.contains_key("max-uploads").then(|| {
                let mut answer = state.answer(request);
                answer.body = String::from_utf8_lossy(&answer.body)
                    .replace(&close, &format!("{INERT_XML}{close}"))
                    .replace("</Upload>", &format!("{INERT_XML}</Upload>"))
                    .into_bytes();
                answer.into()
            })
        });
        assert_eq!(store.sweep_exclusive(std::time::Duration::ZERO).await?, 3);
        let start = "<ListMultipartUploadsResult><Bucket>b</Bucket><MaxUploads>1</MaxUploads>\
                     <IsTruncated>false</IsTruncated>";
        for field in rejected_listing_fields() {
            let xml = format!("{start}{field}</{root}>");
            assert!(uploads_xml(xml.into_bytes()).is_err(), "{field}");
        }
        let incomplete = format!("{start}<Upload>{INERT_XML}</Upload></{root}>");
        assert!(uploads_xml(incomplete.into_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn s3_xml_upload_listings_check_fields_and_cursors() {
        // RustFS 1.0.0 empty upload listing, with empty optional echoes.
        let page = r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <Bucket>bucket</Bucket><IsTruncated>false</IsTruncated><MaxUploads>1000</MaxUploads>
            <Prefix>absent</Prefix><NextKeyMarker/><NextUploadIdMarker/></ListMultipartUploadsResult>"#;
        assert!(uploads_xml(page.as_bytes().to_vec()).is_ok());
        // A final page whose markers name more than it lists is refused by
        // the paging check.
        let mut request = ListMultipartUploads::new(Some("1000".to_string()));
        request.prefix = Some("absent".to_string());
        for (before, after) in [
            ("<NextKeyMarker/>", "<NextKeyMarker>more</NextKeyMarker>"),
            (
                "<NextUploadIdMarker/>",
                "<NextUploadIdMarker>more</NextUploadIdMarker>",
            ),
            ("<NextKeyMarker/>", "<NextKeyMarker>&#x20;</NextKeyMarker>"),
            (
                "<NextUploadIdMarker/>",
                "<NextUploadIdMarker>&#x20;</NextUploadIdMarker>",
            ),
        ] {
            let listed = uploads_xml(page.replace(before, after).into_bytes());
            assert!(
                listed.is_err()
                    || listed.is_ok_and(|listed| uploads_page(
                        &request,
                        &listed,
                        "bucket",
                        1000,
                        &mut HashSet::new(),
                        &mut HashSet::new(),
                    )
                    .is_err()),
                "{after}"
            );
        }
        for (before, after) in [
            (
                "<NextKeyMarker/>",
                "<NextVersionIdMarker>more</NextVersionIdMarker>",
            ),
            ("<NextKeyMarker/>", "<Error/>"),
            ("<NextKeyMarker/>", "<![CDATA[InternalError]]>"),
            ("<NextKeyMarker/>", "InternalError"),
        ] {
            assert!(
                uploads_xml(page.replace(before, after).into_bytes()).is_err(),
                "{after}"
            );
        }
    }

    #[test]
    fn s3_xml_upload_listings_take_the_metadata_aws_sends() -> anyhow::Result<()> {
        // An upload as AWS lists it, with the checksum and version fields
        // its documentation gives values for.
        let page = r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <Bucket>bucket</Bucket><KeyMarker/><UploadIdMarker/>
            <NextKeyMarker>k</NextKeyMarker><NextUploadIdMarker>u</NextUploadIdMarker>
            <Prefix>k</Prefix><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>
            <Upload><Key>k</Key><UploadId>u</UploadId>
            <Initiator><ID>i</ID><DisplayName>d</DisplayName></Initiator>
            <Owner><ID>o</ID><DisplayName>d</DisplayName></Owner>
            <StorageClass>STANDARD</StorageClass><Initiated>2026-12-17T00:00:00.000Z</Initiated>
            <ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm><ChecksumType>FULL_OBJECT</ChecksumType>
            <VersionId>v1</VersionId></Upload></ListMultipartUploadsResult>"#;
        let listed = uploads_xml(page.as_bytes().to_vec())
            .map_err(|_| anyhow::anyhow!("the listing was refused"))?;
        // A final page may name its last upload in its markers.
        let mut request = ListMultipartUploads::new(Some("1000".to_string()));
        request.prefix = Some("k".to_string());
        assert_eq!(
            uploads_page(
                &request,
                &listed,
                "bucket",
                1000,
                &mut HashSet::new(),
                &mut HashSet::new(),
            ),
            Ok(None)
        );
        let named_more = uploads_xml(
            page.replace(
                "<NextKeyMarker>k</NextKeyMarker>",
                "<NextKeyMarker>z</NextKeyMarker>",
            )
            .into_bytes(),
        )
        .map_err(|_| anyhow::anyhow!("the listing was refused"))?;
        assert!(
            uploads_page(
                &request,
                &named_more,
                "bucket",
                1000,
                &mut HashSet::new(),
                &mut HashSet::new(),
            )
            .is_err()
        );
        let uploads = listed.upload.unwrap_or_default();
        assert_eq!(uploads.len(), 1);
        assert!(
            uploads
                .first()
                .is_some_and(|upload| upload.key == "k" && upload.upload_id == "u")
        );
        // Metadata still refuses an error and text where only elements go.
        for (before, after) in [
            (
                "<VersionId>v1</VersionId>",
                "<VersionId><Error/></VersionId>",
            ),
            (
                "<VersionId>v1</VersionId>",
                "<Error><Code>InternalError</Code></Error>",
            ),
        ] {
            assert!(
                uploads_xml(page.replace(before, after).into_bytes()).is_err(),
                "{after}"
            );
        }
        Ok(())
    }
}
