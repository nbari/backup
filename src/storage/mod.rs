//! Where a backup's objects are kept.
//!
//! The engine names an object by what it is ([`ObjectKey`]), never by a path or
//! an object name: each backend maps a key to its own layout. [`BlobStore`] is
//! what a backend does, [`Store`] is the closed set of backends, and
//! [`DestinationKind::of_target`] is the one place that tells what a destination
//! names.
//!
//! The keys of one store are those of one backup: a blob is named by an id that
//! is keyed for its backup, but [`ObjectKey::Catalog`] and [`ObjectKey::Head`]
//! are the same names in every backup, so two backups that are given one root
//! would write over each other's. Nothing writes those two yet; what does has
//! to give each backup a root or a namespace of its own first.

pub mod local;
pub mod s3;

#[cfg(test)]
pub(crate) mod contract;

use crate::utils::hash::BlobDigest;
use anyhow::{Result, anyhow};
use local::LocalStore;
use std::{any::Any, fmt, future::Future, ops::Range, sync::Arc};

/// The id of a blob: the keyed content id of what is sealed in it, in lowercase
/// hex.
///
/// Only a checked id can be made, so a key that holds one is a single name that
/// leads nowhere by itself: `/`, `..` and an absolute path are not hex. (What a
/// backend finds under that name is the backend's: a directory store follows
/// the links it is laid out with.)
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobId(String);

impl BlobId {
    /// The shortest id: a backend may shard by the first characters of one.
    const MIN_LEN: usize = 4;

    /// Check `id` and make it a blob id.
    ///
    /// # Errors
    /// Returns an error if `id` is shorter than four characters or is not
    /// lowercase hex.
    pub fn new(id: impl Into<String>) -> Result<Self> {
        let id = id.into();
        let is_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if id.len() < Self::MIN_LEN || !id.bytes().all(is_hex) {
            return Err(anyhow!("invalid blob id: {id:?}"));
        }

        Ok(Self(id))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What an object of a backup is. A backend maps each key to a path or an
/// object name of its own.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ObjectKey {
    /// A sealed blob.
    Blob(BlobId),
    /// The sealed catalog as it was when the version with this id was recorded.
    Catalog(i64),
    /// The pointer to the newest sealed catalog.
    Head,
}

impl From<BlobId> for ObjectKey {
    fn from(id: BlobId) -> Self {
        Self::Blob(id)
    }
}

/// What a store says about an object without reading it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectMeta {
    /// The size of the object as stored, in bytes.
    pub size: u64,
}

/// What a storage backend does. Every backend passes the same tests
/// (`storage::contract`).
pub trait BlobStore: Send + Sync {
    /// Store `bytes` under `key`, in the place of an object that is there
    /// already. A reader gets the object as it was or as it is now, never a part
    /// of one.
    ///
    /// # Errors
    /// Returns an error if the object cannot be stored.
    fn put(&self, key: &ObjectKey, bytes: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Read the object under `key`: all of it, or the bytes from `range.start`
    /// up to `range.end`, which is not past the end of the object. A range that
    /// ends where it starts reads nothing.
    ///
    /// # Errors
    /// Returns an error if there is no object under `key`, if the range starts
    /// after it ends or ends after the object does, or if the bytes asked for
    /// cannot all be read.
    fn get(
        &self,
        key: &ObjectKey,
        range: Option<Range<u64>>,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// Read the whole object under `key`, which is `len` bytes long. This is
    /// how an object is read to compare it with what is known of it: one of
    /// another length is not read into memory to find out that it is not it,
    /// and what is read is the object from its first byte to its end.
    ///
    /// # Errors
    /// Returns an error if there is no object under `key` or if it cannot all
    /// be read, and [`OtherLength`] if the object is not `len` bytes long (when
    /// it is opened, or by the time it was read).
    fn get_whole(&self, key: &ObjectKey, len: u64) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// What is known of the object under `key` without reading it, or `None`
    /// when there is none.
    ///
    /// # Errors
    /// Returns an error if the store cannot tell: that is not an answer that the
    /// object is absent.
    fn head(&self, key: &ObjectKey) -> impl Future<Output = Result<Option<ObjectMeta>>> + Send;

    /// Every blob of the store, in no order: the ones `head` finds, and nothing
    /// else that is kept there.
    ///
    /// # Errors
    /// Returns an error if a part of the store cannot be listed: a listing is
    /// whole or it is none.
    fn list_blobs(&self) -> impl Future<Output = Result<Vec<(BlobId, ObjectMeta)>>> + Send;

    /// Remove the object under `key`. Removing what is not there is not an
    /// error. When this succeeds, `head` finds nothing under `key`.
    ///
    /// # Errors
    /// Returns an error if an object that is there cannot be removed, or if
    /// something that is no object is in its place and is not removed either.
    fn delete(&self, key: &ObjectKey) -> impl Future<Output = Result<()>> + Send;
}

/// Put the blob of `id` in place at `store`. When this succeeds, `sealed` is
/// what the store holds under the id: it is the one way a run and a repair
/// write a blob, and what they record a copy on.
///
/// The blob takes the place of one that is there. A blob that is found in
/// place may be sealed under a key the catalog never got, and nothing tells so
/// far whether it is: keeping it is for when the catalog records what the
/// sealed bytes are.
///
/// # Errors
/// Returns an error if the blob cannot be stored.
pub async fn store_blob<S: BlobStore>(store: &S, id: &BlobId, sealed: &[u8]) -> Result<()> {
    store.put(&ObjectKey::Blob(id.clone()), sealed).await
}

/// The error of [`BlobStore::get_whole`] for an object that is there and is
/// not as long as was asked: it was read, or looked at, and is not the object
/// that was asked for. Any other error says that the object could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OtherLength {
    /// The length that was asked for.
    pub wanted: u64,
}

impl fmt::Display for OtherLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the object is not {} bytes long", self.wanted)
    }
}

impl std::error::Error for OtherLength {}

/// What reading the copy of a blob at a destination gave.
pub enum BlobCopy {
    /// The blob with the digest on record.
    Blob(Vec<u8>),
    /// Something that is not that blob: another length, or other bytes.
    Damaged,
    /// No copy: there is no object where it would be.
    Gone,
    /// Nothing that says any of these: the copy could not be read, and it is
    /// there, or the store cannot tell whether it is.
    Unread(anyhow::Error),
}

/// Read the copy of the blob of `id` at `store` and compare it with `digest`,
/// the digest on record of the blob. It is the one way a run and a repair
/// read a blob that they pass on or count as the blob: nothing but the whole
/// object with those bytes is one.
///
/// What is read is bounded by the length of the blob (a backend may ask for
/// a byte past it, to see that the object ends there), and the bytes are
/// hashed off the threads that wait for I/O.
///
/// # Errors
/// Returns an error if the comparison could not be run. That the copy cannot
/// be read is an answer ([`BlobCopy::Unread`]), not an error.
pub async fn read_blob<S: BlobStore>(
    store: &S,
    id: &BlobId,
    digest: BlobDigest,
) -> Result<BlobCopy> {
    let key = ObjectKey::Blob(id.clone());
    let bytes = match store.get_whole(&key, digest.len).await {
        Ok(bytes) => bytes,
        Err(err) if err.downcast_ref::<OtherLength>().is_some() => return Ok(BlobCopy::Damaged),
        Err(err) => {
            // The error of a read does not tell an object that is not there
            // from one that cannot be reached; a look at it does. A copy that
            // went away since it was last looked at is gone, and one that is
            // there with another length is not the blob, read or not. Only
            // what may still be the blob is unread.
            return Ok(match store.head(&key).await {
                Ok(None) => BlobCopy::Gone,
                Ok(Some(meta)) if meta.size != digest.len => BlobCopy::Damaged,
                Ok(Some(_)) | Err(_) => BlobCopy::Unread(err),
            });
        }
    };

    Ok(tokio::task::spawn_blocking(move || {
        if digest.is_of(&bytes) {
            BlobCopy::Blob(bytes)
        } else {
            BlobCopy::Damaged
        }
    })
    .await?)
}

/// What kind of place a destination is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationKind {
    /// A directory: a local disk, a mount, a removable drive.
    Filesystem,
    /// An S3-compatible bucket (`s3://bucket/prefix`).
    S3,
}

impl DestinationKind {
    /// The kind a target names: `s3://…` is a bucket, anything else a path.
    #[must_use]
    pub fn of_target(target: &str) -> Self {
        if target.starts_with("s3://") {
            Self::S3
        } else {
            Self::Filesystem
        }
    }

    /// The name of the kind as a catalog keeps it.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::S3 => "s3",
        }
    }

    /// The kind that a catalog keeps under `tag`, if it is one.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "filesystem" => Some(Self::Filesystem),
            "s3" => Some(Self::S3),
            _ => None,
        }
    }
}

/// The store of a destination: one of the backends there are.
#[derive(Clone)]
pub enum Store {
    /// A directory.
    Local(LocalStore),
}

impl Store {
    /// The store of the destination `target` of kind `kind`, or `None` when
    /// there is no backend for that kind yet (S3).
    #[must_use]
    pub fn open(kind: DestinationKind, target: &str) -> Option<Self> {
        match kind {
            DestinationKind::Filesystem => Some(Self::Local(LocalStore::new(target))),
            DestinationKind::S3 => None,
        }
    }

    /// Tie `guard` to what this store writes: a share of it lives until each
    /// object the store has begun to put in place or to remove is dealt with
    /// (see [`LocalStore::holding`]).
    #[must_use]
    pub fn holding(self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        match self {
            Self::Local(store) => Self::Local(store.holding(guard)),
        }
    }
}

impl BlobStore for Store {
    async fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Local(store) => store.put(key, bytes).await,
        }
    }

    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        match self {
            Self::Local(store) => store.get(key, range).await,
        }
    }

    async fn get_whole(&self, key: &ObjectKey, len: u64) -> Result<Vec<u8>> {
        match self {
            Self::Local(store) => store.get_whole(key, len).await,
        }
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        match self {
            Self::Local(store) => store.head(key).await,
        }
    }

    async fn list_blobs(&self) -> Result<Vec<(BlobId, ObjectMeta)>> {
        match self {
            Self::Local(store) => store.list_blobs().await,
        }
    }

    async fn delete(&self, key: &ObjectKey) -> Result<()> {
        match self {
            Self::Local(store) => store.delete(key).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testing::{Stepper, stepping_runtime};
    use std::{path::PathBuf, sync::Mutex};

    /// A copy is the blob only when the whole object has the digest on
    /// record. What has another length or other bytes is damaged, what is not
    /// there is gone, and what cannot be read is neither when it is as long
    /// as the blob (one of another length is damaged, read or not).
    #[tokio::test]
    async fn a_copy_is_read_as_what_it_is() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path());
        let id = BlobId::new("abcd0001")?;
        let key = ObjectKey::Blob(id.clone());
        let path = dir.path().join("ab").join("cd").join("abcd0001");
        let blob = b"the sealed blob".to_vec();
        let digest = BlobDigest::of(&blob);
        let read = || read_blob(&store, &id, digest);

        assert!(matches!(read().await?, BlobCopy::Gone));

        store.put(&key, &blob).await?;
        assert!(matches!(read().await?, BlobCopy::Blob(bytes) if bytes == blob));

        let mut other = blob.clone();
        if let Some(last) = other.last_mut() {
            *last ^= 1;
        }
        let mut longer = blob.clone();
        longer.push(0);
        let beginning = blob.get(..3).unwrap_or_default();
        for damaged in [other.as_slice(), longer.as_slice(), beginning, b""] {
            store.put(&key, damaged).await?;
            assert!(matches!(read().await?, BlobCopy::Damaged), "{damaged:?}");
        }

        // What is not a regular file is no object: there is none.
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(matches!(read().await?, BlobCopy::Gone));
        std::fs::remove_dir(&path)?;

        // There, and not readable (unless everything is, to this user): it
        // may be the blob when it is as long, and is not when it is not.
        for (bytes, may_be_the_blob) in [(blob.as_slice(), true), (beginning, false)] {
            store.put(&key, bytes).await?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
            if std::fs::read(&path).is_err() {
                let copy = read().await?;
                assert_eq!(
                    (
                        matches!(copy, BlobCopy::Unread(_)),
                        matches!(copy, BlobCopy::Damaged)
                    ),
                    (may_be_the_blob, !may_be_the_blob)
                );
            }
        }

        Ok(())
    }

    #[test]
    fn a_blob_id_is_lowercase_hex() -> Result<()> {
        let id = "ab".repeat(32);
        assert_eq!(BlobId::new(id.as_str())?.as_str(), id);
        assert_eq!(BlobId::new("0a1f")?.to_string(), "0a1f");

        Ok(())
    }

    /// What is not an id cannot be made a key, so no backend is ever asked for
    /// a path of somebody's choosing.
    #[test]
    fn what_is_not_an_id_is_refused() {
        for id in [
            "",
            "abc",
            "../../etc/passwd",
            "/etc/passwd",
            "ab/cd",
            "abcd/../../ef",
            "zzzz",
            "abc!",
            "ABCD",
            "abcd\0",
            "abcd ",
            ".abcd",
            "abcdé",
        ] {
            assert!(BlobId::new(id).is_err(), "should refuse {id:?}");
        }
    }

    #[test]
    fn a_target_is_a_bucket_or_a_path() {
        assert_eq!(
            DestinationKind::of_target("s3://bucket/prefix"),
            DestinationKind::S3
        );
        for path in ["/mnt/a", "relative", "s3:/not-a-url", "/s3://x", "S3://x"] {
            assert_eq!(
                DestinationKind::of_target(path),
                DestinationKind::Filesystem,
                "{path}"
            );
        }
    }

    #[test]
    fn a_kind_is_kept_by_its_tag() {
        for kind in [DestinationKind::Filesystem, DestinationKind::S3] {
            assert_eq!(DestinationKind::from_tag(kind.tag()), Some(kind));
        }
        assert_eq!(DestinationKind::from_tag("tape"), None);
    }

    /// A guard that tells, when the last share of it is let go, whether a file
    /// was at `path` at that moment.
    struct Watch {
        path: PathBuf,
        /// Whether the file was there when the guard went; `None` until then.
        seen: Arc<Mutex<Option<bool>>>,
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            if let Ok(mut seen) = self.seen.lock() {
                *seen = Some(self.path.is_file());
            }
        }
    }

    /// What a [`Watch`] saw when it went, if it has gone.
    type Seen = Arc<Mutex<Option<bool>>>;

    fn what_it_saw(seen: &Seen) -> Result<Option<bool>> {
        seen.lock()
            .map(|seen| *seen)
            .map_err(|_| anyhow!("the watch is poisoned"))
    }

    /// A store in a new directory that holds a [`Watch`] on the blob `abcd0001`.
    fn watched_store() -> Result<(tempfile::TempDir, Store, Arc<dyn Any + Send + Sync>, Seen)> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_str().ok_or_else(|| anyhow!("not text"))?;
        let seen = Seen::default();
        let guard: Arc<dyn Any + Send + Sync> = Arc::new(Watch {
            path: dir.path().join("ab").join("cd").join("abcd0001"),
            seen: seen.clone(),
        });
        let store = Store::open(DestinationKind::Filesystem, root)
            .ok_or_else(|| anyhow!("no store"))?
            .holding(guard.clone());

        Ok((dir, store, guard, seen))
    }

    /// A store keeps its share of the guard it is given, and a removal that was
    /// begun has one of its own until the object is gone: also when nobody waits
    /// for it any more, and nobody else has a share.
    #[test]
    fn a_removal_holds_the_guard_until_it_is_done() -> Result<()> {
        stepping_runtime()?.block_on(async {
            let (dir, store, guard, seen) = watched_store()?;
            // The store's share and this one.
            assert_eq!(Arc::strong_count(&guard), 2);

            let key = ObjectKey::Blob(BlobId::new("abcd0001")?);
            let path = dir.path().join("ab").join("cd").join("abcd0001");
            store.put(&key, b"x").await?;
            assert!(path.is_file());
            assert_eq!(Arc::strong_count(&guard), 2);

            // The removal stands still where it needs the thread that is held.
            let mut stepper = Stepper::hold().await?;
            let removal = tokio::spawn({
                let (store, key) = (store.clone(), key.clone());
                async move { store.delete(&key).await }
            });
            stepper.let_tasks_run().await;
            // Whoever asked for it goes away, and so does every other share.
            removal.abort();
            let _ = removal.await;
            assert_eq!(Arc::strong_count(&guard), 3);
            drop(store);
            drop(guard);
            // The removal that is still to come has the last one.
            assert!(path.is_file());
            assert_eq!(what_it_saw(&seen)?, None);

            stepper.step().await?;
            assert!(!path.exists());
            // It was let go when the object was gone, not before.
            assert_eq!(what_it_saw(&seen)?, Some(false));

            Ok(())
        })
    }

    /// An object that gets into place after whoever asked for it is gone got
    /// there under the guard: the step that publishes it has a share of its own
    /// until the object is in place.
    #[test]
    fn an_object_is_published_under_the_guard() -> Result<()> {
        let mut published_alone = 0;
        // The write is left alone after each of the steps it is made of.
        for steps in 0..12 {
            stepping_runtime()?.block_on(async {
                let (dir, store, guard, seen) = watched_store()?;
                let key = ObjectKey::Blob(BlobId::new("abcd0001")?);
                let path = dir.path().join("ab").join("cd").join("abcd0001");

                let mut stepper = Stepper::hold().await?;
                let write = tokio::spawn({
                    let (store, key) = (store.clone(), key.clone());
                    async move { store.put(&key, b"x").await }
                });
                stepper.let_tasks_run().await;
                for _ in 0..steps {
                    stepper.step().await?;
                }
                // Whoever asked for it goes away, and so does every other share.
                write.abort();
                let _ = write.await;
                let was_in_place = path.is_file();
                drop(store);
                drop(guard);

                // What was begun goes through.
                stepper.step().await?;
                if path.is_file() && !was_in_place {
                    // The guard was let go when the object was in place.
                    assert_eq!(what_it_saw(&seen)?, Some(true), "after {steps} steps");
                    published_alone += 1;
                }
                assert!(
                    what_it_saw(&seen)?.is_some(),
                    "a share is left after {steps} steps"
                );

                anyhow::Ok(())
            })?;
        }
        // The case was met: an object that was published with nobody waiting.
        assert!(published_alone > 0);

        Ok(())
    }

    /// A directory has a store, and what has no backend yet has none.
    #[test]
    fn a_destination_has_a_store_when_its_kind_has_a_backend() {
        assert!(Store::open(DestinationKind::Filesystem, "/mnt/a").is_some());
        assert!(Store::open(DestinationKind::S3, "s3://bucket/prefix").is_none());
    }
}
