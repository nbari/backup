//! The store as a [`BlobStore`]: the listings of numbered objects and blobs,
//! the sweep of stopped uploads, and deletes, beside the reads and writes of
//! `read`, `write` and `multipart`.

use super::{
    S3Store,
    error::{Kind, Op},
};
use crate::storage::{
    BlobId, BlobStore, Generation, Numbered, ObjectKey, ObjectMeta, spool::Spooled,
};
use anyhow::Result;
use s3m_core::s3::actions::{AbortMultipartUpload, DeleteObject, ListMultipartUploads};
use std::{collections::HashSet, fmt, io::Write, ops::Range};

/// What a listing is of, in a message.
struct Listing(&'static str);

impl fmt::Display for Listing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl BlobStore for S3Store {
    async fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
        self.replace(key, &Spooled::of(bytes.to_vec())).await
    }

    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        self.read(key, range).await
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

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        Ok(self.look(key).await?)
    }

    async fn list_blobs(&self) -> Result<Vec<(BlobId, ObjectMeta)>> {
        let mut blobs = Vec::new();
        let root = self.root();
        self.list(
            &root.blobs(),
            self.inner.policy.page,
            &Listing("the blobs"),
            |entry| {
                if let Some((id, _)) = root.blob(&entry.key) {
                    blobs.push((id, ObjectMeta { size: entry.size }));
                }
                Ok(())
            },
        )
        .await?;
        Ok(blobs)
    }

    async fn create_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        self.create(key, blob).await
    }

    async fn highest(&self, numbered: Numbered) -> Result<Option<Generation>> {
        let what = Listing(match numbered {
            Numbered::Heads => "the heads",
            Numbered::Catalogs => "the catalogs",
        });
        let root = self.root();
        let mut highest = None;
        self.list(
            &root.numbered(numbered),
            self.inner.policy.page,
            &what,
            |entry| {
                let generation = root.generation(numbered, &entry.key).map_err(|_| {
                    self.error(
                        Op::List,
                        &what,
                        Kind::Protocol(
                            "a name that is not a generation where only generations are",
                        ),
                    )
                })?;
                highest = highest.max(Some(generation));
                Ok(())
            },
        )
        .await?;
        Ok(highest)
    }

    /// Abort every multipart upload of an object this store names: under the
    /// one-writer rule (the backup's lock), each is a write of this backup that
    /// stopped. `idle` is for a disk's temporary files, and not needed here.
    async fn sweep_staging(&self, _idle: std::time::Duration) -> Result<usize> {
        let what = Listing("the uploads");
        let root = self.root();
        let mut request = ListMultipartUploads::new(Some("1000".to_string()));
        request.prefix = Some(root.as_str().to_string());
        let mut seen = HashSet::new();
        let mut aborted = 0;
        loop {
            let page = self
                .retrying(Op::List, &what, || async {
                    Ok(request.request(self.s3()).await?)
                })
                .await?;
            for upload in page.upload.unwrap_or_default() {
                if !root.is_ours(&upload.key) {
                    continue;
                }
                let abort = AbortMultipartUpload::new(&upload.key, &upload.upload_id);
                self.retrying(Op::Abort, &what, || async {
                    Ok(abort.request_if_open(self.s3()).await?)
                })
                .await?;
                aborted += 1;
            }
            if !page.is_truncated {
                return Ok(aborted);
            }
            let next = (page.next_key_marker, page.next_upload_id_marker);
            let fresh = matches!(&next, (Some(key), Some(_)) if !key.is_empty())
                && seen.insert(next.clone());
            if !fresh {
                return Err(self
                    .error(
                        Op::List,
                        &what,
                        Kind::Protocol("a listing of uploads cut short without a way on"),
                    )
                    .into());
            }
            (request.key_marker, request.upload_id_marker) = next;
        }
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
