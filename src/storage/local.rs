//! Local filesystem store.
//!
//! The objects of a backup under a root directory. A blob is named by its
//! (keyed) content id and laid out in a sharded tree (`ab/cd/<id>`) to keep
//! directories small; the sealed catalog of a version is `catalog/<version>`
//! and the pointer to the newest one is `head`. Writes are atomic (temp file +
//! rename), on disk when `put` returns (the file, its name and the directories
//! that lead to it from the root are synced) and **replace** an object that is
//! there: the caller (the engine)
//! holds the bytes that match the key it is recording, so an earlier orphan blob
//! (e.g. from an interrupted run) must be replaced, not kept. Dedup happens a
//! layer up (the engine skips content already recorded in the catalog), so `put`
//! is only called for content that must be (re)written. An object is a regular
//! file: whatever else is at an object's path is neither counted nor read. This
//! is the §6.5 filesystem backend (packs come later); because it only needs a
//! path, it also covers NFS, external drives, and FUSE mounts.
//!
//! A key gives a path under the root by its names alone: a blob id is one name
//! with no separator in it. What the filesystem then makes of the path is the
//! filesystem's: a link is followed, so a store may be laid out with links, and
//! what a link leads to is part of the store; where names are found in any
//! case, an object is found under a name spelled otherwise.

use super::{BlobId, BlobStore, ObjectKey, ObjectMeta, OtherLength, SinkFailed, spool::Spooled};
use anyhow::{Result, anyhow};
use std::{
    any::Any,
    collections::{BTreeSet, HashSet},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{fs, io::AsyncReadExt};

/// Per-process counter making temp filenames unique, so two writers targeting the
/// same object key never share a temp path (which would defeat the atomic rename).
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The directory of the sealed catalogs, under the root.
const CATALOG_DIR: &str = "catalog";

/// The name of the head pointer, under the root.
const HEAD_NAME: &str = "head";

#[derive(Clone)]
pub struct LocalStore {
    root: PathBuf,
    /// Kept alive until every object this store has begun to publish or to
    /// remove is dealt with (see [`LocalStore::holding`]).
    hold: Option<Arc<dyn Any + Send + Sync>>,
    /// The directories whose names this store has synced to disk, so that it
    /// is done once for each and not for every object.
    names: Arc<Names>,
}

/// What a store knows of the names of its directories.
#[derive(Default)]
struct Names {
    /// The directories, the root and below, whose names are on disk.
    synced: Mutex<HashSet<PathBuf>>,
    /// The directories above the root that this store made, or found missing
    /// and was about to make, and whose names are not on disk yet. One stays
    /// here until it is: it exists once it was made, and nothing else says
    /// then that its name still has to be synced. Held for as long as the way
    /// to the root is made, which one writer does at a time.
    made: Mutex<HashSet<PathBuf>>,
}

impl LocalStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            hold: None,
            names: Arc::default(),
        }
    }

    /// Tie `guard` to this store's writes: a share of it lives until each object
    /// that `put` has begun to move into place is there, and until each one that
    /// `delete` has begun to remove is gone.
    ///
    /// The engine passes the backup's lock. The step that publishes or removes
    /// an object is handed to a thread, and it goes through even when the task
    /// that asked for it is dropped meanwhile; the share keeps the lock held
    /// until it has.
    #[must_use]
    pub fn holding(mut self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        self.hold = Some(guard);
        self
    }

    /// Where the object of `key` is: its directory, and its name there.
    ///
    /// A blob is at `<root>/<id[0..2]>/<id[2..4]>/<id>`. Its id is hex, so
    /// none of the three names leads anywhere else.
    fn place(&self, key: &ObjectKey) -> (PathBuf, String) {
        match key {
            ObjectKey::Blob(id) => (blob_directory(&self.root, id), id.to_string()),
            ObjectKey::Catalog(version) => (self.root.join(CATALOG_DIR), version.to_string()),
            ObjectKey::Head => (self.root.clone(), HEAD_NAME.to_string()),
        }
    }

    fn object_path(&self, key: &ObjectKey) -> PathBuf {
        let (directory, name) = self.place(key);
        directory.join(name)
    }
}

impl BlobStore for LocalStore {
    async fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
        self.put_spooled(key, &Spooled::of(bytes.to_vec())).await
    }

    /// Written to a temporary file of its own in the object's directory,
    /// synced, and renamed into place (replacing any object that is there), so
    /// a reader never sees a part of an object. All of it is done on one
    /// thread, which has the store's share of the guard from the first
    /// directory it makes to the removal of a temporary file that was not put
    /// in place: a put whose caller is dropped meanwhile still goes through or
    /// leaves nothing, while the guard is held.
    async fn put_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        let (directory, name) = self.place(key);
        let (root, names, hold) = (self.root.clone(), self.names.clone(), self.hold.clone());
        let blob = blob.clone();

        tokio::task::spawn_blocking(move || {
            let _hold = hold;
            make_directories(&root, &directory, &names)?;
            write_then_rename(&directory, &name, &blob)
        })
        .await?
    }

    /// Only a regular file is an object: a directory, a pipe or a device that is
    /// where one should be is refused, not read.
    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        let path = self.object_path(key);
        let mut file = open_without_waiting(&path).await?;
        // Asked of the file that was opened, so that it is the one that is read.
        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(anyhow!("not a regular file: {}", path.display()));
        }

        let Some(range) = range else {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).await?;
            return Ok(bytes);
        };
        if range.start > range.end || range.end > metadata.len() {
            return Err(anyhow!(
                "cannot read bytes {}..{} of the {} in {}",
                range.start,
                range.end,
                metadata.len(),
                path.display()
            ));
        }
        let length = range.end - range.start;
        let file = file.into_std().await;
        let read = move || read_exactly(file, range.start, length);
        let bytes = tokio::task::spawn_blocking(read).await??;
        // All of them, or an error: a file that became shorter meanwhile does
        // not give a short answer.
        if u64::try_from(bytes.len())? != length {
            return Err(anyhow!(
                "{} ended {} bytes into the {length} asked for",
                path.display(),
                bytes.len()
            ));
        }

        Ok(bytes)
    }

    /// The length is asked of the file that was opened, and the file is read
    /// until it ends or goes past that length: a file that grew by the time
    /// it is read is not the object that was asked for.
    async fn get_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        let path = self.object_path(key);
        let file = open_without_waiting(&path).await?;
        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(anyhow!("not a regular file: {}", path.display()));
        }
        if metadata.len() != len {
            return Err(
                anyhow::Error::new(OtherLength { wanted: len }).context(format!(
                    "{} is {} bytes long",
                    path.display(),
                    metadata.len()
                )),
            );
        }

        let file = file.into_std().await;
        let read = move || read_whole(file, len, sink);
        tokio::task::spawn_blocking(read).await?.map_err(|err| {
            // What the sink did not take is not about this file.
            if err.is::<SinkFailed>() {
                err
            } else {
                err.context(format!("cannot read {}", path.display()))
            }
        })
    }

    /// Only a regular file is an object, and there is none below something that
    /// is not a directory.
    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        match fs::metadata(self.object_path(key)).await {
            Ok(metadata) if metadata.is_file() => Ok(Some(ObjectMeta {
                size: metadata.len(),
            })),
            Ok(_) => Ok(None),
            Err(err) if is_absent(&err) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    async fn list_blobs(&self) -> Result<Vec<(BlobId, ObjectMeta)>> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || blobs_under(&root)).await?
    }

    /// Whatever has the name of the object is removed, so that nothing is there
    /// afterwards: a link (and not what it leads to), a pipe. A directory is
    /// left where it is, and is an error: it is in the way of the object, and
    /// what is in it is not this store's to remove.
    async fn delete(&self, key: &ObjectKey) -> Result<()> {
        let path = self.object_path(key);
        let hold = self.hold.clone();
        let removed = tokio::task::spawn_blocking(move || {
            let _hold = hold;
            std::fs::remove_file(path)
        })
        .await?;

        match removed {
            Ok(()) => Ok(()),
            Err(err) if is_absent(&err) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

/// Read up to `length` bytes of `file` from `start` on: fewer only where the
/// file ends.
///
/// The room for them is asked for once, and not having it is an error like any
/// other of the read. The bytes are read straight into it, so nothing more is
/// needed while they come.
fn read_exactly(mut file: std::fs::File, start: u64, length: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(length)?)
        .map_err(|err| anyhow!("no room to read {length} bytes: {err}"))?;
    file.seek(SeekFrom::Start(start))?;
    file.take(length).read_to_end(&mut bytes)?;

    Ok(bytes)
}

/// How much of an object is read at a time.
const READ_LEN: usize = 64 * 1024;

/// Read `file`, which is to be `len` bytes long, from its first byte to its
/// end into `sink`. It is read until it ends: a file that goes on past `len`
/// is not the object that was asked for ([`OtherLength`]), like one that ends
/// before. So the sink is given back with the whole object in it or not at
/// all, and no more than a part past `len` is ever read. Nothing of the bytes
/// past `len` reaches the sink.
fn read_whole<W: Write>(mut file: std::fs::File, len: u64, mut sink: W) -> Result<W> {
    let mut buffer = vec![0_u8; READ_LEN];
    let mut read = 0_u64;
    loop {
        let size = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => size,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        read = read.saturating_add(u64::try_from(size)?);
        if read > len {
            return Err(OtherLength { wanted: len }.into());
        }
        let part = buffer.get(..size).unwrap_or_default();
        sink.write_all(part).map_err(SinkFailed)?;
    }
    if read != len {
        return Err(OtherLength { wanted: len }.into());
    }

    Ok(sink)
}

/// The directory of the blob `id` under `root`.
fn blob_directory(root: &Path, id: &BlobId) -> PathBuf {
    let (first, second) = shards(id.as_str());
    root.join(first).join(second)
}

/// The names of the two directories a blob id is sharded by: its first two
/// characters, and the two after them.
fn shards(id: &str) -> (&str, &str) {
    let (first, rest) = id.split_at_checked(2).unwrap_or((id, ""));
    let (second, _) = rest.split_at_checked(2).unwrap_or((rest, ""));
    (first, second)
}

/// Whether the error of looking at a path says that nothing is there: no such
/// entry, or something on the way to it that is not a directory.
fn is_absent(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// The blobs under `root`: every id that an entry of its shard names and that
/// `head` finds. What else is in the tree (a temp file, a file in the shard of
/// another id, a directory) is not a blob, as it is none for `head`.
///
/// A name counts in whatever case it is spelled, but nothing is looked at
/// under that spelling: a shard is read, and a blob is looked for, at the path
/// that its id gives, as `head` goes. Where the filesystem finds a name in any
/// case, a blob that is spelled otherwise is so listed like any other, once;
/// elsewhere such an entry leads nowhere, and what is under it does not matter.
///
/// A directory on the way to a blob that cannot be read is an error, not an
/// empty one.
fn blobs_under(root: &Path) -> Result<Vec<(BlobId, ObjectMeta)>> {
    let mut blobs = Vec::new();
    for first in shard_names(root)? {
        let first_path = root.join(&first);
        for second in shard_names(&first_path)? {
            let directory = first_path.join(&second);
            let ids: BTreeSet<BlobId> = names(&directory)?
                .into_iter()
                .filter_map(|name| BlobId::new(name.to_ascii_lowercase()).ok())
                .filter(|id| shards(id.as_str()) == (first.as_str(), second.as_str()))
                .collect();
            for id in ids {
                let path = directory.join(id.as_str());
                match std::fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => {
                        let size = metadata.len();
                        blobs.push((id, ObjectMeta { size }));
                    }
                    Ok(_) => {}
                    Err(err) if is_absent(&err) => {}
                    Err(err) => return Err(anyhow!("cannot look at {}: {err}", path.display())),
                }
            }
        }
    }

    Ok(blobs)
}

/// The shard directories that the entries of `path` name, each once and in
/// lowercase, as an id has them: two characters of a blob id.
fn shard_names(path: &Path) -> Result<BTreeSet<String>> {
    Ok(names(path)?
        .into_iter()
        .map(|name| name.to_ascii_lowercase())
        .filter(|name| name.len() == 2 && BlobId::new(format!("{name}{name}")).is_ok())
        .collect())
}

/// The names of the entries of the directory `path`. There are none where
/// there is no directory. A name that is not text is left out: it is not that
/// of a shard or of a blob.
fn names(path: &Path) -> Result<Vec<String>> {
    let listing = match std::fs::read_dir(path) {
        Ok(listing) => listing,
        Err(err) if is_absent(&err) => return Ok(Vec::new()),
        Err(err) => return Err(anyhow!("cannot list {}: {err}", path.display())),
    };

    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|err| anyhow!("cannot list {}: {err}", path.display()))?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }

    Ok(names)
}

/// Open a file to read it, without waiting for it: a pipe is opened at once (for
/// the caller to refuse) instead of holding the caller until somebody writes.
async fn open_without_waiting(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    options.open(path).await
}

/// How many names a temporary file is tried under before giving up.
const TMP_TRIES: u32 = 64;

/// Make a temporary file for the object `name` in `directory`, under a name
/// that nothing had: one that is taken belongs to someone else (another
/// writer, or one that was stopped), and is neither written to nor removed.
fn temporary_file(directory: &Path, name: &str) -> Result<(PathBuf, std::fs::File)> {
    for _ in 0..TMP_TRIES {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = directory.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }

    Err(anyhow!(
        "no name for a temporary file is free in {}",
        directory.display()
    ))
}

/// Write `blob` to a temporary file in `directory`, sync it, then rename it
/// onto `name` and sync the directory. The temporary file is removed when a
/// step before the rename fails.
///
/// The rename is what publishes the object, and the sync of its directory is
/// what keeps it published through a power failure: a caller records the object
/// in a catalog whose commits are synced, and a record must not outlast what it
/// is a record of.
fn write_then_rename(directory: &Path, name: &str, blob: &Spooled) -> Result<()> {
    let (tmp, mut file) = temporary_file(directory, name)?;
    let written = blob
        .write_to(&mut file)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            std::fs::rename(&tmp, directory.join(name))
        });
    if let Err(err) = written {
        // Its own: made by this put, under a name nothing else had.
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }

    sync_directory(directory)
}

/// Make `directory`, which is `root` or below it, and put on disk the names
/// that lead to it: of each directory from `root` down, and of whatever had to
/// be made to get to `root`. A name that `names` has as synced is on disk
/// already, and a directory that is known costs a look.
///
/// A directory that was just made is in its parent only once the parent is
/// synced; the objects in it would go with it otherwise.
fn make_directories(root: &Path, directory: &Path, names: &Names) -> Result<()> {
    let synced = |path: &Path| locked(&names.synced).contains(path);

    // From the directory up to the root. Where one is synced, so is everything
    // above it.
    let unnamed: Vec<PathBuf> = directory
        .ancestors()
        .take_while(|path| path.starts_with(root) && !synced(path))
        .map(Path::to_path_buf)
        .collect();
    if unnamed.last().is_some_and(|top| top == root) {
        make_root(root, names)?;
    }

    // Each writer syncs what it found unnamed itself, before it goes on: two
    // that make the same directory at once both do.
    if !unnamed.is_empty() {
        std::fs::create_dir_all(directory)?;
    }
    for path in unnamed.into_iter().rev().filter(|path| path != root) {
        sync_directory(parent_of(&path))?;
        locked(&names.synced).insert(path);
    }
    Ok(())
}

/// Make `root` and put its name on disk, with the names of whatever had to be
/// made to get to it.
///
/// One writer at a time: above the root, a directory that is there tells
/// nothing about its name, so what is found missing, made and synced is one
/// step, and a writer that finds a directory another one has just made does
/// not take its name for one that is on disk.
fn make_root(root: &Path, names: &Names) -> Result<()> {
    let mut made = locked(&names.made);
    if locked(&names.synced).contains(root) {
        return Ok(());
    }

    let above = made_above(root, &mut made)?;
    std::fs::create_dir_all(root)?;
    // From the top down, so that a name is taken off only when those above it
    // are.
    for path in above.into_iter().rev() {
        sync_directory(parent_of(&path))?;
        made.remove(&path);
    }
    sync_directory(parent_of(root))?;
    locked(&names.synced).insert(root.to_path_buf());
    Ok(())
}

/// The directories above `root` whose names are still to be put on disk: those
/// that are not there yet, and those that were made and not synced since. They
/// are noted in `made`.
fn made_above(root: &Path, made: &mut HashSet<PathBuf>) -> Result<Vec<PathBuf>> {
    let mut above = Vec::new();
    for path in root.ancestors().skip(1) {
        // The end of a relative path is where it starts from, which is there.
        let there = path.as_os_str().is_empty() || path.try_exists()?;
        if there && !made.contains(path) {
            break;
        }
        made.insert(path.to_path_buf());
        above.push(path.to_path_buf());
    }
    Ok(above)
}

/// What `mutex` guards, also after a thread that held it panicked: a set of
/// names is as good as it was.
fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The directory that `path` is an entry of.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        // The top has no name to sync other than in itself.
        None => path,
    }
}

/// Put the entries of `directory` on disk.
///
/// A filesystem that has no such thing for a directory (some network and FUSE
/// mounts) says so, and that is not a failure of the store: what it keeps of a
/// name is then its own business.
fn sync_directory(directory: &Path) -> Result<()> {
    match std::fs::File::open(directory).and_then(|handle| handle.sync_all()) {
        Ok(()) => Ok(()),
        Err(err) if cannot_be_asked_of_a_directory(&err) => Ok(()),
        Err(err) => Err(anyhow!(
            "cannot sync the directory {}: {err}",
            directory.display()
        )),
    }
}

/// Whether `err` is a filesystem saying that a directory cannot be synced, as
/// opposed to a sync that failed.
fn cannot_be_asked_of_a_directory(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::testing::{Stepper, stepping_runtime},
        storage::contract,
    };

    fn store() -> Result<(tempfile::TempDir, LocalStore)> {
        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path());
        Ok((dir, store))
    }

    fn blob(id: &str) -> Result<ObjectKey> {
        Ok(ObjectKey::Blob(BlobId::new(id)?))
    }

    /// The ids and sizes of a listing, in order.
    async fn listed(store: &LocalStore) -> Result<Vec<(String, u64)>> {
        let mut blobs: Vec<(String, u64)> = store
            .list_blobs()
            .await?
            .into_iter()
            .map(|(id, meta)| (id.to_string(), meta.size))
            .collect();
        blobs.sort();
        Ok(blobs)
    }

    /// The directories whose names this store has put on disk, in order, and
    /// how many it made above its root that still wait for that.
    fn named(store: &LocalStore) -> (Vec<PathBuf>, usize) {
        let mut synced: Vec<PathBuf> = locked(&store.names.synced).iter().cloned().collect();
        synced.sort();
        (synced, locked(&store.names.made).len())
    }

    fn set_mode(path: &Path, mode: u32) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        Ok(std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(mode),
        )?)
    }

    /// Each directory on the way to an object has its name synced: from the
    /// root down, and what had to be made to get to the root. It is done once
    /// for a directory, not for every object in it.
    #[tokio::test]
    async fn the_names_that_lead_to_an_object_are_put_on_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("new").join("store");
        let store = LocalStore::new(&root);

        store.put(&blob("abcd0001")?, b"one").await?;
        let first = vec![root.clone(), root.join("ab"), root.join("ab").join("cd")];
        assert_eq!(named(&store), (first.clone(), 0));

        // Another object in the same place, one at the root, and one written
        // through a copy of the store: nothing new to name.
        store.put(&blob("abcd0002")?, b"two").await?;
        store.put(&ObjectKey::Head, b"head").await?;
        store.clone().put(&blob("abcd0003")?, b"three").await?;
        assert_eq!(named(&store), (first.clone(), 0));

        store.put(&ObjectKey::Catalog(1), b"catalog").await?;
        let mut second = first;
        second.push(root.join("catalog"));
        assert_eq!(named(&store), (second, 0));
        Ok(())
    }

    /// An object is stored when its name is on disk: where the directory it is
    /// in cannot be synced, `put` fails, though the object is in place.
    #[tokio::test]
    async fn an_object_whose_name_cannot_be_synced_is_not_stored() -> Result<()> {
        let (dir, store) = store()?;
        let shard = dir.path().join("ab").join("cd");
        std::fs::create_dir_all(&shard)?;
        // Entries can be made in it, and it cannot be opened.
        set_mode(&shard, 0o300)?;

        let stored = store.put(&blob("abcd0001")?, b"one").await;
        set_mode(&shard, 0o700)?;

        let Err(err) = stored else {
            return Err(anyhow!("stored without its name on disk"));
        };
        assert!(
            format!("{err:#}").contains("cannot sync the directory"),
            "{err:#}"
        );
        assert_eq!(std::fs::read(shard.join("abcd0001"))?, b"one");
        Ok(())
    }

    /// A blob that comes from a file is stored like one that is in memory: in
    /// a directory whose names are put on disk, not when its own name cannot
    /// be, and with no temporary file left where it cannot be written.
    #[tokio::test]
    async fn a_blob_from_a_file_is_stored_like_any_object() -> Result<()> {
        use crate::storage::spool::Scratch;

        let dir = tempfile::tempdir()?;
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch)?;
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(200_000).collect();
        let mut spool = Scratch::new(&scratch).keeping_in_memory(0).spool();
        spool.write_all(&bytes)?;
        let spooled = spool.finish();
        assert!(spooled.in_memory().is_none());

        let root = dir.path().join("new").join("store");
        let store = LocalStore::new(&root);
        let shard = root.join("ab").join("cd");
        store.put_spooled(&blob("abcd0001")?, &spooled).await?;
        assert_eq!(std::fs::read(shard.join("abcd0001"))?, bytes);
        assert_eq!(
            named(&store),
            (vec![root.clone(), root.join("ab"), shard.clone()], 0)
        );

        // Entries can be made in it, and it cannot be opened to sync it.
        set_mode(&shard, 0o300)?;
        let stored = store.put_spooled(&blob("abcd0002")?, &spooled).await;
        set_mode(&shard, 0o700)?;
        let Err(err) = stored else {
            return Err(anyhow!("stored without its name on disk"));
        };
        assert!(
            format!("{err:#}").contains("cannot sync the directory"),
            "{err:#}"
        );

        // What cannot be put in place leaves no temporary file.
        std::fs::create_dir_all(shard.join("abcd0004").join("taken"))?;
        assert!(
            store
                .put_spooled(&blob("abcd0004")?, &spooled)
                .await
                .is_err()
        );
        let mut left: Vec<_> = std::fs::read_dir(&shard)?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        left.sort();
        assert_eq!(left, ["abcd0001", "abcd0002", "abcd0004"]);
        std::fs::remove_dir_all(shard.join("abcd0004"))?;

        // Nothing can be made in it (unless everything can, by this user).
        set_mode(&shard, 0o500)?;
        let stored = store.put_spooled(&blob("abcd0003")?, &spooled).await;
        set_mode(&shard, 0o700)?;
        if stored.is_err() {
            let mut left: Vec<_> = std::fs::read_dir(&shard)?
                .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
                .collect();
            left.sort();
            assert_eq!(left, ["abcd0001", "abcd0002"]);
        }

        Ok(())
    }

    /// A directory that had to be made is synced into the one it is in, also
    /// above the root: a store whose root was not there is on disk with what
    /// leads to it. A name that could not be synced is still to be synced the
    /// next time, when the directory is there and nothing else says so.
    #[tokio::test]
    async fn a_directory_that_was_made_is_put_on_disk_too() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let above = dir.path().join("above");
        std::fs::create_dir(&above)?;
        // Entries can be made in it, and it cannot be opened.
        set_mode(&above, 0o300)?;
        let root = above.join("new").join("store");
        let store = LocalStore::new(&root);

        let mut stored = Vec::new();
        for _ in 0..2 {
            stored.push(store.put(&blob("abcd0001")?, b"one").await);
            stored.push(store.clone().put(&ObjectKey::Head, b"head").await);
        }
        let waiting = named(&store);
        set_mode(&above, 0o700)?;

        for stored in stored {
            let Err(err) = stored else {
                return Err(anyhow!("stored below a name that is not on disk"));
            };
            assert!(
                format!("{err:#}").contains("cannot sync the directory"),
                "{err:#}"
            );
        }
        assert!(root.is_dir());
        assert_eq!(waiting, (Vec::new(), 1));

        // What is above the root and was there is not this store's to name.
        set_mode(dir.path(), 0o300)?;
        let again = store.put(&blob("abcd0001")?, b"one").await;
        set_mode(dir.path(), 0o700)?;
        again?;
        let synced = vec![root.clone(), root.join("ab"), root.join("ab").join("cd")];
        assert_eq!(named(&store), (synced, 0));
        Ok(())
    }

    /// The root and each directory below it are synced into the one they are
    /// in: where that one cannot be opened, nothing is stored.
    #[tokio::test]
    async fn each_directory_on_the_way_is_synced_into_the_one_above() -> Result<()> {
        // The root, which is not there, into the directory it is made in.
        let dir = tempfile::tempdir()?;
        let above = dir.path().join("above");
        std::fs::create_dir(&above)?;
        set_mode(&above, 0o300)?;
        let new = LocalStore::new(above.join("store"));
        let stored = new.put(&blob("abcd0001")?, b"one").await;
        set_mode(&above, 0o700)?;
        assert!(stored.is_err());
        assert_eq!(named(&new), (Vec::new(), 0));

        // A shard directory into the root.
        let (dir, store) = store()?;
        set_mode(dir.path(), 0o300)?;
        let stored = store.put(&blob("abcd0001")?, b"one").await;
        set_mode(dir.path(), 0o700)?;
        assert!(stored.is_err());
        assert_eq!(named(&store), (vec![dir.path().to_path_buf()], 0));
        Ok(())
    }

    /// A root that is given from where the process is leads up to there and no
    /// further.
    #[test]
    fn a_relative_root_ends_where_it_starts_from() -> Result<()> {
        let root = Path::new("no-such-directory-of-a-test").join("store");
        let mut made = HashSet::new();

        let above = made_above(&root, &mut made)?;

        assert_eq!(above, [PathBuf::from("no-such-directory-of-a-test")]);
        assert_eq!(made.len(), 1);
        Ok(())
    }

    /// A filesystem that has no sync for a directory is not a store that fails.
    #[test]
    fn a_directory_that_cannot_be_synced_is_told_from_a_sync_that_failed() {
        for kind in [ErrorKind::InvalidInput, ErrorKind::Unsupported] {
            assert!(cannot_be_asked_of_a_directory(&io::Error::from(kind)));
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            assert!(!cannot_be_asked_of_a_directory(&io::Error::from(kind)));
        }
        assert!(sync_directory(Path::new("/nowhere/at/all")).is_err());
    }

    #[tokio::test]
    async fn the_local_store_does_what_a_backend_does() -> Result<()> {
        let (_dir, store) = store()?;
        contract::check(&store).await
    }

    /// A root that is not there yet is an empty store.
    #[tokio::test]
    async fn a_root_that_does_not_exist_is_an_empty_store() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path().join("not").join("yet"));

        contract::check(&store).await
    }

    #[tokio::test]
    async fn put_overwrites_existing_object() -> Result<()> {
        let (_dir, store) = store()?;
        let key = blob("abcd1234deadbeef")?;

        // An orphan/old blob under this key must be replaced, not kept — the
        // caller holds the bytes that match the key it records.
        store.put(&key, b"old orphan bytes").await?;
        store.put(&key, b"new authoritative bytes").await?;
        assert_eq!(store.get(&key, None).await?, b"new authoritative bytes");

        Ok(())
    }

    /// A guard tied to the store is shared with each write and each removal for
    /// as long as it takes, and given back when the object is dealt with.
    #[tokio::test]
    async fn a_held_guard_is_given_back_after_each_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let guard: Arc<dyn Any + Send + Sync> = Arc::new(());
        let store = LocalStore::new(dir.path()).holding(guard.clone());
        let key = blob("abcd1234deadbeef")?;

        store.put(&key, b"hello world").await?;
        assert_eq!(store.get(&key, None).await?, b"hello world");
        // The store's share and this one.
        assert_eq!(Arc::strong_count(&guard), 2);

        store.delete(&key).await?;
        assert_eq!(store.head(&key).await?, None);
        assert_eq!(Arc::strong_count(&guard), 2);

        Ok(())
    }

    /// Each kind of object has its place under the root.
    #[tokio::test]
    async fn each_object_has_its_place() -> Result<()> {
        let (dir, store) = store()?;
        let id = "abcd1234deadbeef";

        store.put(&blob(id)?, b"x").await?;
        store.put(&ObjectKey::Catalog(7), b"catalog").await?;
        store.put(&ObjectKey::Head, b"head").await?;

        for expected in [
            dir.path().join("ab").join("cd").join(id),
            dir.path().join("catalog").join("7"),
            dir.path().join("head"),
        ] {
            assert!(expected.is_file(), "expected an object at {expected:?}");
        }
        // Nothing is left of the temp files they were written to.
        for directory in [
            dir.path().to_path_buf(),
            dir.path().join("ab").join("cd"),
            dir.path().join("catalog"),
        ] {
            for entry in std::fs::read_dir(directory)? {
                let name = entry?.file_name();
                assert!(!name.to_string_lossy().ends_with(".tmp"), "{name:?}");
            }
        }

        Ok(())
    }

    /// Only what `head` finds is a blob: the listing has those, each once, and
    /// leaves out everything else that is in the tree.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listing_has_the_blobs_and_nothing_else() -> Result<()> {
        let (dir, store) = store()?;
        let shard = dir.path().join("ab").join("cd");
        store.put(&blob("abcd0001")?, b"one").await?;
        store.put(&blob("abcd0002")?, b"second").await?;
        store.put(&blob("0123456789")?, b"").await?;
        store.put(&ObjectKey::Catalog(3), b"catalog").await?;
        store.put(&ObjectKey::Head, b"head").await?;

        // A temp file that a stopped write left behind.
        std::fs::write(shard.join(".abcd0003.1.1.tmp"), b"part")?;
        // A blob in the shard of another id, and a name that is not an id.
        std::fs::write(shard.join("ef010004"), b"misplaced")?;
        std::fs::write(shard.join("notes.txt"), b"notes")?;
        // What is not a regular file.
        std::fs::create_dir(shard.join("abcd0006"))?;
        std::os::unix::fs::symlink("/dev/null", shard.join("abcd0007"))?;
        std::os::unix::fs::symlink(shard.join("nowhere"), shard.join("abcd0008"))?;
        // Files where shard directories are, and directories that are no shards.
        std::fs::write(dir.path().join("ff"), b"not a directory")?;
        std::fs::write(dir.path().join("ab").join("ee"), b"not a directory")?;
        std::fs::create_dir_all(dir.path().join("abc").join("cd"))?;
        std::fs::write(dir.path().join("abc").join("cd").join("abcd0009"), b"x")?;
        // A link to a regular file is a blob (a store may be laid out with links).
        std::fs::write(dir.path().join("elsewhere"), b"payload")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), shard.join("abcd000a"))?;
        // Names in another case. Where the filesystem takes a name in any case
        // they are the blobs of their ids, and elsewhere they are no blobs. The
        // third is the first blob once more, or a file of its own beside it.
        std::fs::write(shard.join("ABCD0005"), b"upper")?;
        std::fs::create_dir_all(dir.path().join("CD").join("EF"))?;
        std::fs::write(
            dir.path().join("CD").join("EF").join("CDEF000B"),
            b"shouted",
        )?;
        std::fs::create_dir_all(dir.path().join("AB").join("CD"))?;
        std::fs::write(dir.path().join("AB").join("CD").join("ABCD0001"), b"one")?;

        let listing = listed(&store).await?;
        // What `head` finds, of every id that anything in the tree could name.
        let mut found = Vec::new();
        for id in [
            "0123456789",
            "abcd0001",
            "abcd0002",
            "abcd0003",
            "abcd0005",
            "abcd0006",
            "abcd0007",
            "abcd0008",
            "abcd0009",
            "abcd000a",
            "cdef000b",
            "ef010004",
        ] {
            if let Some(meta) = store.head(&blob(id)?).await? {
                found.push((id.to_string(), meta.size));
            }
        }
        assert_eq!(listing, found);

        // Whatever the filesystem makes of the case of a name.
        for expected in [
            ("0123456789", 0),
            ("abcd0001", 3),
            ("abcd0002", 6),
            ("abcd000a", 7),
        ] {
            let (id, size) = expected;
            assert!(listing.contains(&(id.to_string(), size)), "{id}");
        }
        for id in [
            "abcd0003", "abcd0006", "abcd0007", "abcd0008", "abcd0009", "ef010004",
        ] {
            assert!(listing.iter().all(|(listed, _)| listed != id), "{id}");
        }
        // Both of the ones in another case where the filesystem finds a name in
        // any case (as it finds the second blob here), and neither elsewhere.
        let any_case = shard.join("ABCD0002").is_file();
        for id in ["abcd0005", "cdef000b"] {
            let is_listed = listing.iter().any(|(listed, _)| listed == id);
            assert_eq!(is_listed, any_case, "{id}");
        }

        Ok(())
    }

    /// An object that becomes shorter while a range of it is read gives an
    /// error, never fewer bytes than were asked for.
    #[test]
    fn a_range_of_an_object_that_shrinks_is_an_error() -> Result<()> {
        let mut failed = 0;
        // The object shrinks after each of the steps the read is made of.
        for steps in 0..8 {
            stepping_runtime()?.block_on(async {
                let (dir, store) = store()?;
                let key = blob("abcd0001")?;
                store.put(&key, &[7; 4096]).await?;
                let path = dir.path().join("ab").join("cd").join("abcd0001");

                let mut stepper = Stepper::hold().await?;
                let read = tokio::spawn({
                    let (store, key) = (store.clone(), key.clone());
                    async move { store.get(&key, Some(1000..3000)).await }
                });
                stepper.let_tasks_run().await;
                for _ in 0..steps {
                    stepper.step().await?;
                }
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)?
                    .set_len(1500)?;
                drop(stepper);

                match read.await? {
                    // The read was over before the object shrank.
                    Ok(bytes) => assert_eq!(bytes.len(), 2000, "after {steps} steps"),
                    Err(_) => failed += 1,
                }

                anyhow::Ok(())
            })?;
        }
        assert!(failed > 0);

        Ok(())
    }

    /// A file that is not as long as the object when it is read is not the
    /// object, whatever its length was when it was opened: one that goes on
    /// does not give its beginning, and one that ends before gives no part.
    #[test]
    fn a_file_of_another_length_is_not_read_as_the_object() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("object");
        let other_length = |len: u64| {
            read_whole(std::fs::File::open(&path)?, len, Vec::new())
                .err()
                .and_then(|error| error.downcast_ref::<OtherLength>().copied())
                .ok_or_else(|| anyhow!("{len} bytes were read as the object"))
        };

        std::fs::write(&path, [7; 4096])?;
        assert_eq!(
            read_whole(std::fs::File::open(&path)?, 4096, Vec::new())?,
            [7; 4096]
        );

        // One byte more, and many; and what begins like the object.
        for longer in [4097, 9000] {
            std::fs::write(&path, vec![7; longer])?;
            assert_eq!(other_length(4096)?, OtherLength { wanted: 4096 });
        }
        // Much more: what is past the length is not handed over on the way to
        // saying so.
        std::fs::write(&path, vec![7; 5 * READ_LEN])?;
        let wanted = u64::try_from(2 * READ_LEN)?;
        let error = read_whole(std::fs::File::open(&path)?, wanted, UpTo(wanted)).err();
        assert_eq!(
            error.and_then(|error| error.downcast_ref::<OtherLength>().copied()),
            Some(OtherLength { wanted })
        );
        // Shorter, and empty.
        for shorter in [4095, 0] {
            std::fs::write(&path, vec![7; shorter])?;
            assert_eq!(other_length(4096)?, OtherLength { wanted: 4096 });
        }
        assert_eq!(
            read_whole(std::fs::File::open(&path)?, 0, Vec::new())?,
            Vec::<u8>::new()
        );

        Ok(())
    }

    /// A temporary name that something has is passed over: what has it is
    /// neither written to nor removed.
    #[tokio::test]
    async fn a_temporary_name_that_is_taken_is_left_alone() -> Result<()> {
        let (dir, store) = store()?;
        let directory = dir.path().join("ab").join("cd");
        std::fs::create_dir_all(&directory)?;
        let next = TMP_SEQ.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 8)
            .map(|seq| directory.join(format!(".abcd0001.{}.{seq}.tmp", std::process::id())))
            .collect();
        for path in &taken {
            std::fs::write(path, b"someone else's")?;
        }

        store.put(&blob("abcd0001")?, b"the object").await?;

        assert_eq!(std::fs::read(directory.join("abcd0001"))?, b"the object");
        for path in &taken {
            assert_eq!(std::fs::read(path)?, b"someone else's");
        }

        Ok(())
    }

    /// Counts down the bytes it has room for, and fails when more come.
    struct UpTo(u64);

    impl Write for UpTo {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let len = u64::try_from(bytes.len()).map_err(std::io::Error::other)?;
            self.0 = self
                .0
                .checked_sub(len)
                .ok_or_else(|| std::io::Error::other("more than was asked for"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An object that gets longer or shorter while it is read whole gives an
    /// error or the object as it was, never its beginning and never more.
    #[test]
    fn a_whole_object_that_changes_length_is_an_error() -> Result<()> {
        for new_len in [8192, 1500] {
            let mut failed = 0;
            // The length changes after each of the steps the read is made of.
            for steps in 0..8 {
                stepping_runtime()?.block_on(async {
                    let (dir, store) = store()?;
                    let key = blob("abcd0001")?;
                    store.put(&key, &[7; 4096]).await?;
                    let path = dir.path().join("ab").join("cd").join("abcd0001");

                    let mut stepper = Stepper::hold().await?;
                    let read = tokio::spawn({
                        let (store, key) = (store.clone(), key.clone());
                        async move { store.get_whole(&key, 4096).await }
                    });
                    stepper.let_tasks_run().await;
                    for _ in 0..steps {
                        stepper.step().await?;
                    }
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&path)?
                        .set_len(new_len)?;
                    drop(stepper);

                    match read.await? {
                        // The read was over before the length changed.
                        Ok(bytes) => assert_eq!(bytes, [7; 4096], "after {steps} steps"),
                        Err(_) => failed += 1,
                    }

                    anyhow::Ok(())
                })?;
            }
            assert!(failed > 0, "to {new_len}");
        }

        Ok(())
    }

    /// A range that memory has no room for is an error of the read, not the
    /// end of the process: checked in a process of its own that may not have
    /// that much memory. (The test runs itself there, and is that process when
    /// it is given the store to read.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_range_that_memory_has_no_room_for_is_an_error() -> Result<()> {
        const STORE: &str = "BACKUP_TEST_RANGE_STORE";
        const GIB: u64 = 1 << 30;

        if let Some(root) = std::env::var_os(STORE) {
            let store = LocalStore::new(PathBuf::from(root));
            let key = blob("abcd0001")?;
            let Err(err) = store.get(&key, Some(0..2 * GIB)).await else {
                return Err(anyhow!("two GiB were read where one is allowed"));
            };
            assert!(err.to_string().contains("no room to read"), "{err:#}");
            // The store goes on working: what fits is read.
            let fits = store.get(&key, Some(GIB..GIB + (16 << 20))).await?;
            assert_eq!(fits.len(), 16 << 20);
            return Ok(());
        }

        // An object of four GiB that takes no room on the disk.
        let (dir, store) = store()?;
        let key = blob("abcd0001")?;
        store.put(&key, b"").await?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("ab").join("cd").join("abcd0001"))?
            .set_len(4 * GIB)?;

        let output = std::process::Command::new("sh")
            .arg("-c")
            // One GiB of address space, in KiB.
            .arg(r#"ulimit -v 1048576 && exec "$0" "$@""#)
            .arg(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::local::tests::a_range_that_memory_has_no_room_for_is_an_error",
                "--nocapture",
            ])
            .env(STORE, dir.path())
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // The process did run the read.
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));

        Ok(())
    }

    /// What is in the place of an object and is not a directory is removed with
    /// it; a directory is left, and is an error.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_removal_leaves_nothing_but_a_directory() -> Result<()> {
        use std::process::Command;

        let (dir, store) = store()?;
        let shard = dir.path().join("ab").join("cd");
        std::fs::create_dir_all(&shard)?;

        std::fs::write(dir.path().join("elsewhere"), b"payload")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), shard.join("abcd0001"))?;
        std::os::unix::fs::symlink(shard.join("nowhere"), shard.join("abcd0002"))?;
        assert!(
            Command::new("mkfifo")
                .arg(shard.join("abcd0003"))
                .status()?
                .success()
        );
        for id in ["abcd0001", "abcd0002", "abcd0003"] {
            store.delete(&blob(id)?).await?;
            assert!(shard.join(id).symlink_metadata().is_err(), "{id}");
        }
        // The link went, not the file it led to.
        assert_eq!(std::fs::read(dir.path().join("elsewhere"))?, b"payload");

        let directory = shard.join("abcd0004");
        std::fs::create_dir(&directory)?;
        std::fs::write(directory.join("kept"), b"kept")?;
        assert!(store.delete(&blob("abcd0004")?).await.is_err());
        assert_eq!(std::fs::read(directory.join("kept"))?, b"kept");
        assert_eq!(store.head(&blob("abcd0004")?).await?, None);

        Ok(())
    }

    /// A directory that cannot be read is not an empty one: the listing fails,
    /// and `head` does not say that a blob in it is absent.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_that_cannot_be_read_fails_the_listing() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let (dir, store) = store()?;
        let key = blob("abcd0001")?;
        store.put(&key, b"one").await?;
        store.put(&blob("ef010002")?, b"two").await?;
        let shard = dir.path().join("ab").join("cd");

        // A directory that no blob can be in is not looked into: one that is
        // no shard, and, where a name is found in one case only, a shard that
        // is spelled as no id is.
        let any_case = dir.path().join("AB").is_dir();
        let mut closed = vec![dir.path().join("private")];
        if !any_case {
            closed.extend([dir.path().join("EE"), dir.path().join("ab").join("CD")]);
        }
        for directory in &closed {
            std::fs::create_dir(directory)?;
            std::fs::write(directory.join("abcd0001"), b"inside")?;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o000))?;
        }
        let with_closed = listed(&store).await;
        for directory in &closed {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755))?;
            std::fs::remove_dir_all(directory)?;
        }
        assert_eq!(with_closed?.len(), 2);

        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o000))?;
        // Whoever may read every directory (root) is not kept out by its mode.
        let kept_out = std::fs::read_dir(&shard).is_err();
        let listing = store.list_blobs().await;
        let found = store.head(&key).await;
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o755))?;

        if kept_out {
            assert!(listing.is_err(), "a part of the store was not listed");
            assert!(found.is_err(), "the blob was not looked at");
        }
        assert_eq!(listed(&store).await?.len(), 2);

        Ok(())
    }

    /// What is not a regular file is not an object, and is not read: a pipe
    /// would hold the reader, and a device gives bytes that were never stored.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_regular_file_is_an_object() -> Result<()> {
        use std::{os::unix::fs::OpenOptionsExt, process::Command, time::Duration};

        let (dir, store) = store()?;
        let shard = dir.path().join("ab").join("cd");
        std::fs::create_dir_all(&shard)?;

        let directory = "abcd0001";
        std::fs::create_dir(shard.join(directory))?;
        let pipe = "abcd0002";
        assert!(
            Command::new("mkfifo")
                .arg(shard.join(pipe))
                .status()?
                .success()
        );
        let device = "abcd0003";
        std::os::unix::fs::symlink("/dev/null", shard.join(device))?;
        let linked = "abcd0004";
        std::fs::write(dir.path().join("elsewhere"), b"payload")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), shard.join(linked))?;

        for id in [directory, pipe, device] {
            let key = blob(id)?;
            assert_eq!(store.head(&key).await?, None, "{id}");
            // Refused at once: nobody ever writes to the pipe.
            for range in [None, Some(0..0)] {
                let read =
                    tokio::time::timeout(Duration::from_secs(10), store.get(&key, range)).await;
                if read.is_err() {
                    // A reader that waits on the pipe is let go, for the test to end.
                    let _ = std::fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(shard.join(id));
                }
                assert!(read?.is_err(), "{id}");
            }
        }
        // A link to a regular file is one (a store may be laid out with links).
        assert_eq!(
            store.head(&blob(linked)?).await?,
            Some(ObjectMeta { size: 7 })
        );
        assert_eq!(store.get(&blob(linked)?, None).await?, b"payload");
        assert_eq!(store.get(&blob(linked)?, Some(3..7)).await?, b"load");

        // Where a file is in the place of a shard directory, there is no object
        // (and none can be put there, and there is none to remove).
        std::fs::write(dir.path().join("ef"), b"not a directory")?;
        let below = blob("efcd0005")?;
        assert_eq!(store.head(&below).await?, None);
        assert!(store.get(&below, None).await.is_err());
        assert!(store.put(&below, b"x").await.is_err());
        store.delete(&below).await?;
        assert!(
            store
                .list_blobs()
                .await?
                .iter()
                .all(|(id, _)| id.as_str() != "efcd0005")
        );

        Ok(())
    }
}
