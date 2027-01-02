//! Local filesystem store.
//!
//! Each backup has a namespace under the destination. Packs live under
//! `packs/<shard>/<hash>`. Catalog pieces and manifests have their own
//! sharded digest directories. Heads live under `heads/<term-directory>/<generation>` and the
//! marker is at `destination`.
//! Enrollment makes the destination directory and the namespace. Operations
//! open the destination relative to its directory handle and report a missing
//! namespace as a store error.
//!
//! `create_spooled` creates or confirms an object. It writes through an
//! exclusive temporary file under `.tmp` and syncs the file and the directories
//! that give the object its name.

//! Each object key gives a path under the root. The store opens each
//! component below the root without following links.

use super::{
    AlreadyThere, BlobStore, CatalogObjects, InventoryEntry, Namespace, NoNamespace, NotMounted,
    ObjectFamily, ObjectKey, ObjectMeta, OtherLength, PACK_DIR, PackHash, SinkFailed, Undecided,
    digest_from_name, pack_listing,
    spool::{ScratchFileError, Spooled},
};
use crate::utils::{format::escaped_path, hash::BlobDigest};
use anyhow::{Context, Result, anyhow, bail};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{AtFlags, FileType, Mode, OFlags, linkat, mkdirat, openat, unlinkat},
    io::Errno,
};
use std::{
    any::Any,
    collections::{BTreeSet, HashSet},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::{fs, io::AsyncReadExt};

/// Per-process counter making temp filenames unique, so two writers targeting the
/// same object key never share a temp path (which would defeat the atomic rename).
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The directory of the heads, under the root.
#[cfg(test)]
const HEADS_DIR: &str = "heads";

/// The name of the marker of the destination, under the root.
const MARKER_NAME: &str = "destination";

/// The directory of the temporary files of `create_spooled`, under the root.
const TMP_DIR: &str = ".tmp";

#[cfg(test)]
tokio::task_local! {
    pub(crate) static BAD_BYTE: u64;
}

#[derive(Clone)]
pub struct LocalStore {
    root: PathBuf,
    loss_search: bool,
    /// For permission diagnostics only. Recovery may have no local catalog.
    catalog_owner: Option<u32>,
    /// The destination's directory, which has to be there: the store makes
    /// what is below it and nothing above.
    base: Option<PathBuf>,
    /// Kept alive until every object this store has begun to publish or to
    /// remove is dealt with (see [`LocalStore::holding`]).
    hold: Option<Arc<dyn Any + Send + Sync>>,
    /// The directories whose names this store has synced to disk, so that it
    /// is done once for each and not for every object.
    names: Arc<Names>,
    shortage: Arc<Mutex<Option<Shortage>>>,
    /// The destination's directory and the namespace in it, opened once
    /// ([`LocalStore::pinned`]): everything is then done in them, wherever
    /// their paths lead meanwhile.
    pinned: Option<Arc<Pinned>>,
    /// Whether something is mounted on the destination's directory held
    /// open: [`crate::utils::stat::mounted_on`], which a test can replace.
    mounted: MountedOn,
}

/// The question whether something is mounted on a directory held open (at
/// a path).
type MountedOn = fn(&OwnedFd, &Path) -> rustix::io::Result<bool>;

/// The directories a pinned store works in, held open.
struct Pinned {
    base: OwnedFd,
    root: OwnedFd,
}

/// Which directory (device and number) the held directory `held` is, as
/// `Existing` takes it: one identity on every platform.
fn identity_of(held: &OwnedFd) -> Result<(u64, u64)> {
    let held = std::fs::File::from(held.try_clone()?).metadata()?;
    Ok((
        std::os::unix::fs::MetadataExt::dev(&held),
        std::os::unix::fs::MetadataExt::ino(&held),
    ))
}

/// What a store knows of the names of its directories.
#[derive(Default)]
struct Names {
    /// The directories, the root and below, whose names this store has
    /// synced (or found it cannot sync, on a filesystem that has no sync for
    /// a directory). Every write syncs the names on its way again; this says
    /// which were, and keeps the way to a root made by `new` from being made
    /// twice.
    synced: Mutex<HashSet<PathBuf>>,
    /// The directories above the root that this store made, or found missing
    /// and was about to make, and whose names are not on disk yet. One stays
    /// here until it is: it exists once it was made, and nothing else says
    /// then that its name still has to be synced. Held for as long as the way
    /// to the root is made, which one writer does at a time.
    made: Mutex<HashSet<PathBuf>>,
}

/// The files (device and file number) that a store synced to disk as an
/// object, or as what became one: a test asks of an object whether its file
/// was synced ([`take_synced_file`]). Kept by tests only.
#[cfg(test)]
static SYNCED_FILES: Mutex<BTreeSet<(i128, i128)>> = Mutex::new(BTreeSet::new());

/// Sync `file`, an object or the file that is to be one, to disk.
fn sync_object(file: &std::fs::File) -> io::Result<()> {
    crate::utils::durability::sync(file)?;
    #[cfg(test)]
    {
        let stat = rustix::fs::fstat(file)?;
        locked(&SYNCED_FILES).insert((i128::from(stat.st_dev), i128::from(stat.st_ino)));
    }
    Ok(())
}

/// Whether the file at `object` was synced as an object since this was
/// last asked of it.
///
/// # Errors
/// Returns an error if `object` cannot be looked at.
#[cfg(test)]
pub(crate) fn take_synced_file(object: &Path) -> io::Result<bool> {
    let stat = rustix::fs::lstat(object)?;
    let file = (i128::from(stat.st_dev), i128::from(stat.st_ino));
    Ok(locked(&SYNCED_FILES).remove(&file))
}

impl LocalStore {
    /// The store whose objects are under `root`, which is made (with what
    /// leads to it) when an object is first written: for tests, which look at
    /// a store's objects without a destination around it. A destination's
    /// store is [`LocalStore::at`].
    #[cfg(test)]
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            loss_search: false,
            catalog_owner: None,
            base: None,
            hold: None,
            names: Arc::default(),
            shortage: Arc::default(),
            pinned: None,
            mounted: crate::utils::stat::mounted_on,
        }
    }

    /// The store of the backup of `namespace` in the destination directory
    /// `destination`, which has to be there when an object is written.
    #[must_use]
    pub fn at(destination: impl Into<PathBuf>, namespace: &Namespace) -> Self {
        let base = destination.into();
        Self {
            root: base.join(namespace.as_str()),
            loss_search: false,
            catalog_owner: None,
            base: Some(base),
            hold: None,
            names: Arc::default(),
            shortage: Arc::default(),
            pinned: None,
            mounted: crate::utils::stat::mounted_on,
        }
    }

    pub(crate) fn for_loss_search(&self) -> Self {
        Self {
            loss_search: true,
            ..self.clone()
        }
    }

    pub(crate) fn shortage(&self) -> Option<Shortage> {
        *locked(&self.shortage)
    }

    pub(crate) fn for_space_probe(&self) -> Self {
        Self {
            hold: None,
            ..self.clone()
        }
    }

    pub(crate) fn space(&self, ident: Option<[u8; 16]>) -> Option<super::space::DiskSpace> {
        let root = self.open_root_to_read().ok()??;
        if let Some(ident) = ident {
            // Status has no key. Compare the marker identity only to avoid
            // sampling the wrong disk. The observation never grants credit.
            let marker = openat(
                &root,
                MARKER_NAME,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            let meta = rustix::fs::fstat(&marker).ok()?;
            if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile {
                return None;
            }
            let mut bytes = [0; crate::format1::marker::MARKER_LEN];
            let mut file = std::fs::File::from(marker);
            file.read_exact(&mut bytes).ok()?;
            if u64::try_from(meta.st_size).ok()? != u64::try_from(bytes.len()).ok()?
                || crate::format1::marker::Marker::sampled_destination(&bytes)
                    .ok()?
                    .as_bytes()
                    != ident
            {
                return None;
            }
        }
        super::space::sample(root.as_fd())
    }

    pub(crate) fn for_owner(mut self, uid: u32) -> Self {
        self.catalog_owner = Some(uid);
        self
    }

    /// This store, told by `mounted` whether something is mounted on the
    /// destination's directory: a mount needs privileges a test does not
    /// have.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_mounted_on(mut self, mounted: MountedOn) -> Self {
        self.mounted = mounted;
        self
    }

    /// The store of the backup of `namespace` at the destination `destination`,
    /// whose directory is `existing` (with what is missing of it): the
    /// destination's directory and the namespace are made in the directory
    /// that was looked at, and the store is held to the ones that were made
    /// (see [`LocalStore::pinned`]), never to what their paths lead to later.
    ///
    /// # Errors
    /// See [`make_directories_in`].
    pub fn made_at(
        destination: impl Into<PathBuf>,
        namespace: &Namespace,
        existing: Existing,
    ) -> Result<Self> {
        let mut store = Self::at(destination, namespace);
        let (base, root) =
            make_directories_held(existing, &[std::ffi::OsStr::new(namespace.as_str())])?;
        let base = base.ok_or_else(|| anyhow!("no namespace was made"))?;
        store.pinned = Some(Arc::new(Pinned { base, root }));
        Ok(store)
    }

    /// This store, with the destination's directory and the namespace in it
    /// opened now and held: every object is then looked for, read and made in
    /// the directories that were opened, also when a path leads elsewhere
    /// meanwhile (a disk that is taken away and another one mounted in its
    /// place). What is admitted as the destination on record stays the one a
    /// command works with.
    ///
    /// # Errors
    /// Returns an error if either directory is not there (a disk that is not
    /// mounted) or cannot be opened.
    pub fn pinned(&self) -> Result<Self> {
        let (base, path) = self.open_base().map_err(|err| self.diagnose(err))?;
        let root = self
            .open_namespace_in(&base, path)
            .map_err(|err| self.diagnose(err))?;
        let mut store = self.clone();
        store.pinned = Some(Arc::new(Pinned { base, root }));
        Ok(store)
    }

    /// The directories whose names this store, or a copy of it, has synced
    /// to disk, in order.
    #[cfg(test)]
    pub(crate) fn synced_names(&self) -> Vec<PathBuf> {
        let mut synced: Vec<PathBuf> = locked(&self.names.synced).iter().cloned().collect();
        synced.sort();
        synced
    }

    /// Which directory (device and number) the destination's directory that
    /// this store holds is, if it holds one ([`LocalStore::pinned`]).
    ///
    /// # Errors
    /// Returns an error if the directory it holds cannot be looked at.
    pub fn held_identity(&self) -> Result<Option<(u64, u64)>> {
        self.pinned
            .as_ref()
            .map(|pinned| identity_of(&pinned.base))
            .transpose()
    }

    /// Which directory (device and number) the namespace that this store
    /// holds is, if it holds one ([`LocalStore::pinned`]).
    ///
    /// # Errors
    /// Returns an error if the directory it holds cannot be looked at.
    pub fn held_namespace(&self) -> Result<Option<(u64, u64)>> {
        self.pinned
            .as_ref()
            .map(|pinned| identity_of(&pinned.root))
            .transpose()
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
    fn place(&self, key: &ObjectKey) -> (PathBuf, String) {
        let (components, name) = Self::components(key);
        (self.path_for_components(&components), name)
    }

    fn path_for_components(&self, components: &[String]) -> PathBuf {
        let mut path = self.root.clone();
        path.extend(components);
        path
    }

    pub(crate) fn object_path(&self, key: &ObjectKey) -> PathBuf {
        let (directory, name) = self.place(key);
        directory.join(name)
    }

    /// The directories under the root that lead to the object of `key`, and
    /// its name there.
    fn components(key: &ObjectKey) -> (Vec<String>, String) {
        let sharded =
            |dir: &str, name: String| (vec![dir.to_string(), shard(&name).to_string()], name);
        match key {
            ObjectKey::Pack(hash, _) => sharded(PACK_DIR, hash.to_hex()),
            ObjectKey::PruneCanary(digest) => {
                let (dir, hash) = sharded(PACK_DIR, hex::encode(digest.hash));
                (dir, format!("{hash}.canary"))
            }
            ObjectKey::CatalogPiece(digest) => {
                sharded(CatalogObjects::Pieces.directory(), hex::encode(digest.hash))
            }
            ObjectKey::CatalogManifest(digest) => sharded(
                CatalogObjects::Manifests.directory(),
                hex::encode(digest.hash),
            ),
            ObjectKey::Format1Head(path) => path.components(),
            ObjectKey::Format1Marker => (Vec::new(), MARKER_NAME.to_string()),
        }
    }

    /// The root, held open to look for objects in it, and nothing made.
    ///
    /// The destination's directory and the backup's namespace in it have to be
    /// there: they are made when the destination is added, and where either is
    /// missing the disk is not mounted (a mount point that is left is an empty
    /// directory), so nothing can be told of what it holds, which is not an
    /// answer that an object is not there. Everything that is looked for is
    /// then looked for relative to this handle, in the directory that was found.
    ///
    /// A store made with [`LocalStore::new`] has no such directory: where its
    /// root is not there, it holds nothing (`None`).
    fn open_root_to_read(&self) -> Result<Option<OwnedFd>> {
        if self.base.is_none() {
            return match open_directory_at(rustix::fs::CWD, &self.root) {
                Ok(root) => Ok(Some(root)),
                Err(Errno::NOENT) => Ok(None),
                Err(err) => Err(directory_error("open", &self.root, err)),
            };
        }
        self.open_namespace().map(Some)
    }

    /// The namespace in the destination's directory, held open: the one that
    /// was pinned, or the one there is now.
    fn open_namespace(&self) -> Result<OwnedFd> {
        if let Some(pinned) = &self.pinned {
            return pinned
                .root
                .try_clone()
                .map_err(|err| anyhow!("cannot open {}: {err}", self.root.display()));
        }
        let (base_fd, base) = self.open_base()?;
        self.open_namespace_in(&base_fd, base)
    }

    /// The destination's directory, held open, and its path.
    fn open_base(&self) -> Result<(OwnedFd, &Path)> {
        let base = self
            .base
            .as_deref()
            .ok_or_else(|| anyhow!("a store without a destination's directory"))?;
        let base_fd =
            open_directory_at(rustix::fs::CWD, base).map_err(|err| base_refused(base, err))?;
        Ok((base_fd, base))
    }

    /// The directory under `root` that `components` name, held open, if it is
    /// there; nothing is made.
    fn find_directory(&self, root: OwnedFd, components: &[String]) -> Result<Option<OwnedFd>> {
        let mut directory = root;
        let mut path = self.root.clone();
        for component in components {
            path.push(component);
            directory = match open_directory_below(&directory, component.as_str()) {
                Ok(next) => next,
                Err(err) if self.loss_search && err != Errno::NOENT && not_a_directory(err) => {
                    let stat = rustix::fs::statat(
                        &directory,
                        component.as_str(),
                        AtFlags::SYMLINK_NOFOLLOW,
                    )?;
                    return Err(obstacle(&path, FileType::from_raw_mode(stat.st_mode)));
                }
                Err(err) if not_a_directory(err) => return Ok(None),
                Err(err) => return Err(directory_error("open", &path, err)),
            };
        }
        Ok(Some(directory))
    }

    /// The directory of the object of `key`, held open, if it is there.
    fn find_object_directory(&self, key: &ObjectKey) -> Result<Option<(OwnedFd, String)>> {
        let (components, name) = Self::components(key);
        let Some(root) = self.open_root_to_read()? else {
            return Ok(None);
        };
        Ok(self
            .find_directory(root, &components)?
            .map(|directory| (directory, name)))
    }

    /// Open the object of `key` to read it, without waiting for it (a pipe
    /// is opened at once, for the caller to refuse). An object that is not
    /// there is an error like any other.
    fn open_object(&self, key: &ObjectKey) -> Result<std::fs::File> {
        let path = self.object_path(key);
        let Some((directory, name)) = self.find_object_directory(key)? else {
            return Err(anyhow!(
                "cannot open {}: it is not there",
                escaped_path(&path)
            ));
        };
        open_object_at(&directory, &name, &path)
    }

    fn diagnose(&self, err: anyhow::Error) -> anyhow::Error {
        match err.downcast::<Denied>() {
            Ok(denied) => denied.access_error(&self.root, self.catalog_owner),
            Err(other) => other,
        }
    }

    /// A write takes its own share of the guard into the closure. Resolve
    /// denials here, where we know which backup the operation was for.
    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = Self {
            hold: None,
            ..self.clone()
        };
        tokio::task::spawn_blocking(move || work(&store).map_err(|err| store.diagnose(err))).await?
    }

    /// [`LocalStore::open_object`], on a thread of its own.
    async fn open_object_async(&self, key: &ObjectKey) -> Result<fs::File> {
        let key = key.clone();
        let file = self.blocking(move |store| store.open_object(&key)).await?;
        Ok(fs::File::from_std(file))
    }

    async fn read_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        let path = self.object_path(key);
        let file = self.open_object_async(key).await?;
        let metadata = file.metadata().await.map_err(|err| {
            let err = anyhow!(err).context(format!("cannot read {}", escaped_path(&path)));
            Undecided(err)
        })?;
        if !metadata.is_file() {
            return Err(anyhow!("not a regular file: {}", escaped_path(&path)));
        }
        if metadata.len() != len {
            return Err(
                anyhow::Error::new(OtherLength { wanted: len }).context(format!(
                    "{} is {} bytes long",
                    escaped_path(&path),
                    metadata.len()
                )),
            );
        }

        let file = file.into_std().await;
        let cancel = CancelRead::default();
        let cancelled = Arc::clone(&cancel.0);
        let read = move || read_whole(&file, Some(len), sink, &cancelled);
        let (sink, _) = tokio::task::spawn_blocking(read).await?.map_err(|err| {
            if err.is::<SinkFailed>() {
                err
            } else {
                err.context(format!("cannot read {}", escaped_path(&path)))
            }
        })?;
        Ok(sink)
    }

    /// The root, held open to write below it: the backup's namespace in the
    /// destination's directory, which has to be there (see
    /// [`LocalStore::open_root_to_read`]); nothing above or at the root is
    /// made. The name of the root is synced.
    ///
    /// A store made with [`LocalStore::new`] makes its root with what leads
    /// to it.
    fn open_root_to_write(&self, durability: Durability) -> Result<OwnedFd> {
        if self.base.is_none() {
            make_root(&self.root, &self.names)?;
            if durability == Durability::Strict {
                let parent = parent_of(&self.root);
                let parent_fd = open_directory_at(rustix::fs::CWD, parent)
                    .map_err(|err| directory_error("open", parent, err))?;
                sync_directory_fd(&parent_fd, parent, durability)?;
            }
            return open_directory_at(rustix::fs::CWD, &self.root)
                .map_err(|err| directory_error("open", &self.root, err));
        }
        let (base_fd, base, root) = if let Some(pinned) = &self.pinned {
            let base = self
                .base
                .as_deref()
                .ok_or_else(|| anyhow!("a store without a destination's directory"))?;
            let cloned = |fd: &OwnedFd, path: &Path| {
                fd.try_clone()
                    .map_err(|err| anyhow!("cannot open {}: {err}", path.display()))
            };
            (
                cloned(&pinned.base, base)?,
                base,
                cloned(&pinned.root, &self.root)?,
            )
        } else {
            let (base_fd, base) = self.open_base()?;
            let root = self.open_namespace_in(&base_fd, base)?;
            (base_fd, base, root)
        };
        // The name of the namespace, like every name on the way.
        sync_directory_fd(&base_fd, base, durability)?;
        Ok(root)
    }

    /// The namespace in the destination's directory held open as `base_fd`.
    fn open_namespace_in(&self, base_fd: &OwnedFd, base: &Path) -> Result<OwnedFd> {
        let name = self
            .root
            .file_name()
            .ok_or_else(|| anyhow!("a store root without a name"))?;
        // The namespace is the hex of the backup's key: text.
        let namespace = || name.to_string_lossy().into_owned();
        open_directory_below(base_fd, name).map_err(|err| match err {
            // The destination's path is a link, which was followed to open
            // the directory it leads to: one that holds the namespace is
            // used as the destination, but one that does not is never taken
            // for a disk that is away. What the link leads to is not the
            // mount point the destination names, so whether something is
            // mounted there tells nothing of the disk.
            Errno::NOENT if is_link(base) => anyhow!(
                "the destination {} is a link, and the directory it leads to does not hold \
                 this backup ({}): a link at a destination's path is never taken for a disk \
                 that is away. Check where the link leads, and mount the disk there",
                base.display(),
                namespace()
            ),
            // Nothing of that name (a link, even one that leads nowhere, is
            // not followed and is refused otherwise): a mount point left
            // empty, unless a volume is mounted on it.
            Errno::NOENT => match (self.mounted)(base_fd, base) {
                Ok(false) => anyhow::Error::new(NotMounted::EmptyMountPoint {
                    destination: base.to_path_buf(),
                    namespace: namespace(),
                }),
                Ok(true) => anyhow::Error::new(NoNamespace {
                    destination: base.to_path_buf(),
                    namespace: namespace(),
                    unsure: None,
                }),
                Err(err) => anyhow::Error::new(NoNamespace {
                    destination: base.to_path_buf(),
                    namespace: namespace(),
                    unsure: Some(err.to_string()),
                }),
            },
            // `ELOOP`, `EMLINK` on FreeBSD, `ENOTDIR` on Linux: a link or a
            // file in its place.
            Errno::NOTDIR | Errno::LOOP | Errno::MLINK => anyhow!(
                "the destination {} holds something else than the directory of this backup \
                 ({}): a link or a file is in its place",
                base.display(),
                namespace()
            ),
            err => directory_error("open", &self.root, err),
        })
    }

    /// The directory under the root held open as `root` that `components`
    /// name, held open, made where it is not there, with the name of each
    /// directory on the way synced, every time: a directory that is found may
    /// not be the one whose name was synced before.
    ///
    /// Everything is done relative to the root that was opened: what is made
    /// is made in the directory that was found there, also when its path leads
    /// elsewhere meanwhile (a disk that is taken away).
    fn make_directory(
        &self,
        root: &OwnedFd,
        components: &[String],
        durability: Durability,
    ) -> Result<OwnedFd> {
        let mut directory = open_directory_below(root, ".")
            .map_err(|err| directory_error("open", &self.root, err))?;
        let mut path = self.root.clone();
        for component in components {
            directory = self.child(&directory, &path, component.as_ref(), durability)?;
            path.push(component);
        }
        Ok(directory)
    }

    /// The directory `name` in the directory `parent` (which is at
    /// `parent_path`), made if it is not there, its name synced, and held open.
    fn child(
        &self,
        parent: &OwnedFd,
        parent_path: &Path,
        name: &std::ffi::OsStr,
        durability: Durability,
    ) -> Result<OwnedFd> {
        let path = parent_path.join(name);
        match mkdirat(parent, name, Mode::from_raw_mode(0o777)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err @ (Errno::NOSPC | Errno::DQUOT)) => {
                return Err(destination_full("make", &path, err.into()));
            }
            Err(err) => return Err(entry_error("make", &path, err)),
        }
        let directory = open_directory_below(parent, name)
            .map_err(|err| directory_error("open", &path, err))?;
        // Every time: a name that was synced once may have been moved away
        // and back since, or be another directory's now.
        sync_directory_fd(parent, parent_path, durability)?;
        locked(&self.names.synced).insert(path);
        Ok(directory)
    }
}

/// How much the sync of a directory is counted on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Durability {
    /// A filesystem that has no sync for a directory is taken at its word:
    /// what it keeps of a name is its own business (packs, which a repair
    /// can find missing and write again).
    Lenient,
    /// It is not: an object that is created counts only once its name is on
    /// disk (heads, catalog manifests and pieces, markers).
    Strict,
}

/// Open the directory `path` in `at`, to make and find things in it,
/// following a link: only for a path that is given (a destination's
/// directory, the root of a store made with [`LocalStore::new`]).
fn open_directory_at<P: rustix::path::Arg, Fd: rustix::fd::AsFd>(
    at: Fd,
    path: P,
) -> rustix::io::Result<OwnedFd> {
    openat(
        at,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

#[derive(Debug)]
struct Denied {
    action: &'static str,
    err: Errno,
    target: PathBuf,
    inspect: Option<PathBuf>,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot {}: {}. Check access:\n{}",
            self.action,
            self.err,
            escaped_path(&self.target)
        )
    }
}

impl std::error::Error for Denied {}

fn directory_error(action: &'static str, path: &Path, err: Errno) -> anyhow::Error {
    operation_error(action, path, Some(path), err)
}

fn entry_error(action: &'static str, path: &Path, err: Errno) -> anyhow::Error {
    operation_error(action, path, Some(parent_of(path)), err)
}

fn operation_error(
    action: &'static str,
    target: &Path,
    inspect: Option<&Path>,
    err: Errno,
) -> anyhow::Error {
    if matches!(err, Errno::ACCESS | Errno::PERM) {
        return Denied {
            action,
            err,
            target: target.to_owned(),
            inspect: inspect.map(without_trailing_slash),
        }
        .into();
    }
    anyhow!("cannot {action} {}: {err}", escaped_path(target))
}

impl Denied {
    /// Only the namespace and its contents are the backup's. The disk
    /// and the directories leading to it may be shared.
    fn access_error(self, namespace: &Path, catalog: Option<u32>) -> anyhow::Error {
        let Some(path) = &self.inspect else {
            return self.into();
        };
        for candidate in path.ancestors().take_while(|p| p.starts_with(namespace)) {
            match rustix::fs::lstat(candidate) {
                Ok(stat)
                    if matches!(
                        FileType::from_raw_mode(stat.st_mode),
                        FileType::Directory | FileType::RegularFile
                    ) =>
                {
                    let advice = crate::utils::stat::owner_advice(candidate, stat.st_uid, catalog);
                    return anyhow!("cannot {}: {}. {advice}", self.action, self.err);
                }
                Err(Errno::ACCESS | Errno::PERM) => {}
                _ => break,
            }
        }
        self.into()
    }
}

/// Why the destination's directory `base` could not be opened (`err`). It
/// is absent ([`NotMounted::Missing`]) only when nothing is at its path,
/// looked at without following a link at its end (also when the path ends
/// in a slash, [`without_trailing_slash`]): a link that leads nowhere, a file, or a
/// path through something that is not a directory is another error.
fn base_refused(base: &Path, err: Errno) -> anyhow::Error {
    let refused = |why: &str| anyhow!("cannot open the destination {}: {why}", escaped_path(base));
    match err {
        Errno::NOENT => {
            match rustix::fs::statat(
                rustix::fs::CWD,
                without_trailing_slash(base),
                AtFlags::SYMLINK_NOFOLLOW,
            ) {
                Err(Errno::NOENT) => anyhow::Error::new(NotMounted::Missing {
                    destination: base.to_path_buf(),
                }),
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                    refused("it is a link that leads to nothing")
                }
                _ => refused(&err.to_string()),
            }
        }
        Errno::NOTDIR => refused("it, or something on the way to it, is not a directory"),
        err => operation_error("open the destination", base, None, err),
    }
}

/// Whether the last component of `path` is a link, looked at without
/// following it ([`without_trailing_slash`]).
fn is_link(path: &Path) -> bool {
    rustix::fs::statat(
        rustix::fs::CWD,
        without_trailing_slash(path),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Symlink)
}

/// `path` without a trailing slash, which would make a look that does not
/// follow a link at its end follow it all the same.
fn without_trailing_slash(path: &Path) -> PathBuf {
    path.components().collect()
}

/// Whether opening a directory with [`open_directory_below`] failed because
/// there is none of that name: nothing, something else, or a link (`ELOOP`,
/// and `EMLINK` on FreeBSD, where Linux says `ENOTDIR`).
pub(crate) fn not_a_directory(err: Errno) -> bool {
    matches!(
        err,
        Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK
    )
}

/// Open the directory `name` in the directory held open as `at`, which is
/// in a destination: never through a link. A link found under a name of the
/// store (the namespace, a shard, `heads`) does not lead it to what may be
/// another disk.
fn open_directory_below<P: rustix::path::Arg, Fd: rustix::fd::AsFd>(
    at: Fd,
    name: P,
) -> rustix::io::Result<OwnedFd> {
    openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Every directory that a store of this test process synced, in order.
#[cfg(test)]
static DIRECTORY_SYNCS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// How often the directory `path` was synced.
#[cfg(test)]
pub(crate) fn directory_syncs(path: &Path) -> usize {
    locked(&DIRECTORY_SYNCS)
        .iter()
        .filter(|synced| synced.as_path() == path)
        .count()
}

/// Put the entries of the directory held open as `directory` (at `path`) on
/// disk. Whether that was done: a filesystem that has no such thing for a
/// directory says so, which is not a failure where `durability` is lenient.
fn sync_directory_fd(directory: &OwnedFd, path: &Path, durability: Durability) -> Result<bool> {
    match crate::utils::durability::sync(directory) {
        Ok(()) => {
            #[cfg(test)]
            locked(&DIRECTORY_SYNCS).push(path.to_path_buf());
            Ok(true)
        }
        Err(err)
            if durability == Durability::Lenient
                && (err == Errno::INVAL || is_unsupported(err)) =>
        {
            Ok(false)
        }
        Err(err) => Err(destination_write_error(
            "sync the directory",
            path,
            err.into(),
        )),
    }
}

impl LocalStore {
    pub(crate) async fn confirm_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        self.persist(key, blob, false).await
    }

    async fn persist(&self, key: &ObjectKey, blob: &Spooled, create: bool) -> Result<()> {
        super::check_encoding(key, blob)?;
        let (components, name) = Self::components(key);
        let directory = self.path_for_components(&components);
        let (blob, key, hold) = (blob.clone(), key.clone(), self.hold.clone());
        let durability = if matches!(key, ObjectKey::Pack(..)) {
            Durability::Lenient
        } else {
            Durability::Strict
        };
        self.blocking(move |store| {
            let _hold = hold;
            let result = (|| {
                let root = store.open_root_to_write(durability)?;
                let fd = store.make_directory(&root, &components, durability)?;
                let fingerprint = if !create || exists_at(&fd, &name, &directory.join(&name))? {
                    confirm(&fd, &directory, &name, &blob, durability)?
                } else {
                    let tmp =
                        store.make_directory(&root, &[TMP_DIR.to_string()], Durability::Lenient)?;
                    create_by_link(
                        (&tmp, &store.root.join(TMP_DIR)),
                        &fd,
                        (&directory, &name),
                        &blob,
                        durability,
                    )?
                };
                // Reopen from the pinned root: a replaced directory cannot
                // prove that this name still denotes the confirmed bytes.
                let again = store.find_directory(root.try_clone()?, &components)?;
                still_named(again.as_ref(), &name, &directory.join(&name), fingerprint)
            })();
            result
                .map_err(|err| store.describe_space_failure(err, blob.digest().len))
                .map_err(|err| match err.downcast::<Taken>() {
                    Ok(Taken) => AlreadyThere { key }.into(),
                    Err(err) => err,
                })
        })
        .await
    }

    pub(crate) async fn undescribed_packs(
        &self,
        known: impl Fn(PackHash) -> Result<bool> + Send + 'static,
    ) -> Result<u64> {
        self.blocking(move |store| {
            let root = store.open_namespace()?;
            let Some(dir) = store.find_directory(root, &[PACK_DIR.to_owned()])? else {
                return Ok(0);
            };
            count_unknown(&dir, &store.root.join(PACK_DIR), 0, None, &known)
        })
        .await
    }

    async fn list_sharded(&self, dir: &'static str) -> Result<Vec<BlobDigest>> {
        self.blocking(move |store| {
            let Some(root) = store.open_root_to_read()? else {
                return Ok(Vec::new());
            };
            sharded_under(&root, &store.root, dir)
        })
        .await
    }
}

impl BlobStore for LocalStore {
    /// A pack is synced with its intent on record
    /// ([`Durability::Lenient`]); the other objects count only once their
    /// names are on disk ([`Durability::Strict`]).
    ///
    /// An object that is there is compared with `blob`, byte for byte, first.
    /// Otherwise `blob` is written to a temporary file of its own in `.tmp`,
    /// synced, and given its name with a hard link, which fails when the name
    /// is taken: nothing is ever replaced. Where there are no hard links (some
    /// FUSE mounts), a rename that does not replace is used; a filesystem that
    /// has neither cannot have objects created on it. The names that lead to
    /// the object are synced, and a filesystem that cannot sync a directory
    /// cannot either.
    async fn create_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        self.persist(key, blob, true).await
    }

    /// A read can come from the cache of a file that a crash before its
    /// sync would lose, and says nothing of the names that lead to it.
    fn complete_read_confirms_durable(&self) -> bool {
        false
    }

    /// The staging place is `.tmp` in the root: only the temporary files of
    /// [`temporary_file`] are removed there, and only regular files.
    async fn sweep_exclusive(&self, idle: std::time::Duration) -> Result<usize> {
        let hold = self.hold.clone();
        self.blocking(move |store| {
            let _hold = hold;
            let Some(root) = store.open_root_to_read()? else {
                return Ok(0);
            };
            sweep_in(&root, &store.root.join(TMP_DIR), idle)
        })
        .await
    }

    /// Only a regular file is an object: a directory, a pipe or a device that is
    /// where one should be is refused, not read.
    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        let path = self.object_path(key);
        let mut file = self.open_object_async(key).await?;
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

    async fn get_small(&self, key: &ObjectKey, lengths: &[u64]) -> Result<Vec<u8>> {
        let path = self.object_path(key);
        let file = self.open_object_async(key).await?;
        let metadata = file.metadata().await?;
        anyhow::ensure!(
            metadata.is_file(),
            "not a regular file: {}",
            escaped_path(&path)
        );
        let len = metadata.len();
        anyhow::ensure!(
            lengths.contains(&len),
            "invalid length of {key}: {len} bytes"
        );
        // Check for growth or truncation of the opened object during the read.
        let mut bytes = Vec::new();
        file.take(len.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        anyhow::ensure!(
            u64::try_from(bytes.len())? == len,
            "the length of {key} changed while reading"
        );
        Ok(bytes)
    }

    async fn get_range_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
        mut sink: W,
    ) -> Result<W> {
        #[cfg(test)]
        if BAD_BYTE
            .try_with(|byte| range.contains(byte))
            .unwrap_or(false)
        {
            return Err(io::Error::from_raw_os_error(libc::EIO).into());
        }
        let path = self.object_path(key);
        let file = self.open_object_async(key).await?;
        let metadata = file.metadata().await?;
        if !metadata.is_file() || range.start > range.end || range.end > metadata.len() {
            return Err(anyhow::Error::new(OtherLength {
                wanted: range.end.saturating_sub(range.start),
            })
            .context(format!(
                "cannot read bytes {}..{} of the {} in {}",
                range.start,
                range.end,
                metadata.len(),
                escaped_path(&path)
            )));
        }
        let mut file = file.into_std().await;
        let evidence = self.loss_search.then(|| (self.clone(), key.clone()));
        let cancel = CancelRead::default();
        let cancelled = Arc::clone(&cancel.0);
        tokio::task::spawn_blocking(move || {
            let len = range.end - range.start;
            let expected = if let Some((store, key)) = evidence {
                Some((store, key, fingerprint(&rustix::fs::fstat(&file)?)))
            } else {
                None
            };
            file.seek(SeekFrom::Start(range.start))?;
            let mut read = file.take(len);
            let mut buffer = vec![0; READ_LEN];
            loop {
                let n = match read_block(&mut read, &mut buffer, &cancelled) {
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    result => result?,
                };
                if n == 0 {
                    break;
                }
                sink.write_all(buffer.get(..n).unwrap_or_default())
                    .map_err(SinkFailed)?;
            }
            if read.limit() != 0 {
                return Err(
                    anyhow::Error::new(OtherLength { wanted: len }).context(format!(
                        "cannot read bytes {}..{} in {}",
                        range.start,
                        range.end,
                        escaped_path(&path)
                    )),
                );
            }
            if let Some((store, key, before)) = expected {
                let (dir, name) = store
                    .find_object_directory(&key)?
                    .context("Pack directory disappeared")?;
                still_named(Some(&dir), &name, &path, before)?;
            }
            Ok(sink)
        })
        .await?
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
        #[cfg(test)]
        if matches!(key, ObjectKey::Pack(..))
            && BAD_BYTE.try_with(|byte| *byte < len).unwrap_or(false)
        {
            return Err(io::Error::from_raw_os_error(libc::EIO).into());
        }
        self.read_into(key, len, sink).await
    }

    async fn get_complete_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        #[cfg(test)]
        if matches!(key, ObjectKey::Pack(..)) && BAD_BYTE.try_with(|_| ()).is_ok() {
            return Err(Undecided(io::Error::from_raw_os_error(libc::EIO).into()).into());
        }
        let (store, key) = (self.clone(), key.clone());
        let cancel = CancelRead::default();
        let cancelled = Arc::clone(&cancel.0);
        let sink = tokio::task::spawn_blocking(move || {
            let (components, name) = Self::components(&key);
            let path = store.object_path(&key);
            let Some(root) = store.open_root_to_read()? else {
                bail!("cannot open {}: it is not there", escaped_path(&path));
            };
            let Some(dir) = store.find_directory(root.try_clone()?, &components)? else {
                bail!("cannot open {}: it is not there", escaped_path(&path));
            };
            let file = open_object_at(&dir, &name, &path)?;
            read_evidence(&file, sink, &cancelled)
                .and_then(|(sink, expected)| {
                    // Resolve the name from the held root. The original shard
                    // descriptor still works even if its directory was moved.
                    let again = store.find_directory(root, &components)?;
                    let Some(again) = again else {
                        bail!("the object directory disappeared");
                    };
                    let opened = rustix::fs::fstat(&dir)?;
                    let named = rustix::fs::fstat(&again)?;
                    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino) {
                        bail!("the object directory was replaced");
                    }
                    still_named(Some(&again), &name, &path, expected)?;
                    Ok(sink)
                })
                .map_err(|err| {
                    if err.is::<SinkFailed>() {
                        err
                    } else {
                        Undecided(err.context(format!("cannot read {}", escaped_path(&path))))
                            .into()
                    }
                })
        })
        .await?
        .map_err(|err| self.diagnose(err))?;
        Ok((sink, None))
    }

    /// Only a regular file is an object, and there is none below something that
    /// is not a directory.
    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        let key = key.clone();
        self.blocking(move |store| {
            let path = store.object_path(&key);
            let Some((directory, name)) = store.find_object_directory(&key)? else {
                return Ok(None);
            };
            match rustix::fs::statat(&directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                    Ok(Some(ObjectMeta {
                        size: u64::try_from(stat.st_size)?,
                    }))
                }
                Ok(stat) if store.loss_search => {
                    Err(obstacle(&path, FileType::from_raw_mode(stat.st_mode)))
                }
                Ok(_) | Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
                Err(err) => Err(entry_error("look at", &path, err)),
            }
        })
        .await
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

    async fn inventory(
        &self,
        family: ObjectFamily,
        mut visit: impl FnMut(InventoryEntry) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.blocking(move |store| {
            let Some(root) = store.open_root_to_read()? else {
                return Ok(());
            };
            inventory_under(&root, &store.root, family, &mut visit)
        })
        .await
    }

    async fn delete_batch(&self, keys: &[ObjectKey]) -> Result<()> {
        for batch in keys.chunks(1000) {
            let (keys, hold) = (batch.to_vec(), self.hold.clone());
            self.blocking(move |store| {
                let _hold = hold;
                for key in &keys {
                    store.unlink_object(key)?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await?;
        }
        Ok(())
    }

    async fn delete_batch_confirmed(&self, keys: &[ObjectKey]) -> Result<Vec<bool>> {
        Ok(self
            .delete_batch_reasons(keys)
            .await?
            .into_iter()
            .map(|reason| reason.is_none())
            .collect())
    }

    async fn delete_batch_reasons(&self, keys: &[ObjectKey]) -> Result<Vec<Option<String>>> {
        let (keys, hold) = (keys.to_vec(), self.hold.clone());
        self.blocking(move |store| {
            let _hold = hold;
            Ok(keys
                .iter()
                .map(|key| {
                    store
                        .unlink_object(key)
                        .err()
                        .map(|err| format!("{:#}", store.diagnose(err)))
                })
                .collect())
        })
        .await
    }

    /// Whatever has the name of the object is removed, so that nothing is there
    /// afterwards: a link (and not what it leads to), a pipe. A directory is
    /// left where it is, and is an error: it is in the way of the object, and
    /// what is in it is not this store's to remove.
    async fn delete(&self, key: &ObjectKey) -> Result<()> {
        let (key, hold) = (key.clone(), self.hold.clone());
        self.blocking(move |store| {
            let _hold = hold;
            let path = store.object_path(&key);
            let Some((directory, name)) = store.find_object_directory(&key)? else {
                return Ok(());
            };
            match unlinkat(&directory, name.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(err) => Err(entry_error("remove", &path, err)),
            }
        })
        .await
    }
}

impl LocalStore {
    // These synchronous operations don't pass through `blocking`, which
    // normally resolves a denial against the store's namespace and owner.
    pub(crate) fn canary_directories(&self, hash: &[u8; 32]) -> Result<u8> {
        self.missing_canary_directories(hash)
            .map_err(|err| self.diagnose(err))
    }

    fn missing_canary_directories(&self, hash: &[u8; 32]) -> Result<u8> {
        let root = self
            .open_root_to_read()?
            .context("missing canary destination root")?;
        let mut missing = 0;
        let packs = self.root.join(PACK_DIR);
        let name = hex::encode(hash);
        let shard = shard(&name);
        match open_directory_below(&root, PACK_DIR) {
            Ok(parent) => {
                if !exists_at(&parent, shard, &packs.join(shard))? {
                    missing |= CANARY_SHARD;
                }
            }
            Err(Errno::NOENT) => missing |= CANARY_PACKS | CANARY_SHARD,
            Err(err) => return Err(directory_error("open", &packs, err)),
        }
        if !exists_at(&root, TMP_DIR, &self.root.join(TMP_DIR))? {
            missing |= CANARY_TMP;
        }
        Ok(missing)
    }

    pub(crate) fn clean_canary_directories(&self, hash: &[u8; 32], created: u8) -> Result<()> {
        self.remove_canary_directories(hash, created)
            .map_err(|err| self.diagnose(err))
    }

    fn remove_canary_directories(&self, hash: &[u8; 32], created: u8) -> Result<()> {
        let root = self
            .open_root_to_read()?
            .context("missing canary destination root")?;
        let packs = self.root.join(PACK_DIR);
        if created & CANARY_SHARD != 0 {
            match open_directory_below(&root, PACK_DIR) {
                Ok(parent) => remove_empty_directory(&parent, shard(&hex::encode(hash)), &packs)?,
                Err(Errno::NOENT) => {}
                Err(err) => return Err(directory_error("open", &packs, err)),
            }
        }
        if created & CANARY_PACKS != 0 {
            remove_empty_directory(&root, PACK_DIR, &self.root)?;
        }
        if created & CANARY_TMP != 0 {
            remove_empty_directory(&root, TMP_DIR, &self.root)?;
        }
        Ok(())
    }

    fn unlink_object(&self, key: &ObjectKey) -> Result<()> {
        self.unlink_object_with(key, || Ok(()))
    }

    /// Put the absence of an object on disk, and remove nothing: after a crash,
    /// an unlink whose directory was not synced can be undone. An object that
    /// is there has no absence to settle.
    pub(crate) async fn sync_absent(&self, key: &ObjectKey) -> Result<()> {
        let (key, hold) = (key.clone(), self.hold.clone());
        self.blocking(move |store| {
            let _hold = hold;
            store.settle_absence(&key, false, || Ok(()))
        })
        .await
    }

    fn unlink_object_with(
        &self,
        key: &ObjectKey,
        after_open: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.settle_absence(key, true, after_open)
    }

    fn settle_absence(
        &self,
        key: &ObjectKey,
        unlink: bool,
        after_open: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let (components, name) = Self::components(key);
        let Some(mut directory) = self.open_root_to_read()? else {
            return Ok(());
        };
        let mut path = self.root.clone();
        for component in &components {
            match open_directory_below(&directory, component.as_str()) {
                Ok(next) => {
                    directory = next;
                    path.push(component);
                }
                Err(Errno::NOENT) => {
                    sync_directory_fd(&directory, &path, Durability::Strict)?;
                    let root = self
                        .open_root_to_read()?
                        .context("destination root moved during deletion")?;
                    anyhow::ensure!(
                        self.find_directory(root, &components)?.is_none(),
                        "object parent moved during deletion at {}",
                        escaped_path(&path.join(component))
                    );
                    return Ok(());
                }
                Err(err) => return Err(directory_error("open", &path.join(component), err)),
            }
        }
        after_open()?;
        let object = path.join(&name);
        let look = || rustix::fs::statat(&directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW);
        match look() {
            Ok(_) if !unlink => return Ok(()),
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                match unlinkat(&directory, name.as_str(), AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(err) => return Err(entry_error("remove", &object, err)),
                }
            }
            Err(Errno::NOENT) => {}
            Ok(_) => bail!("{} is not a regular object", escaped_path(&object)),
            Err(err) => return Err(entry_error("look at", &object, err)),
        }
        sync_directory_fd(&directory, &path, Durability::Strict)?;
        let root = self
            .open_root_to_read()?
            .context("destination root moved during deletion")?;
        let current = self
            .find_directory(root, &components)?
            .context("object parent moved during deletion")?;
        let old_stat = rustix::fs::fstat(&directory)?;
        let new_stat = rustix::fs::fstat(&current)?;
        anyhow::ensure!(
            (old_stat.st_dev, old_stat.st_ino) == (new_stat.st_dev, new_stat.st_ino),
            "object parent moved during deletion"
        );
        anyhow::ensure!(
            matches!(
                rustix::fs::statat(&current, name.as_str(), AtFlags::SYMLINK_NOFOLLOW),
                Err(Errno::NOENT)
            ),
            "cannot confirm absence of {}",
            escaped_path(&object)
        );
        Ok(())
    }
}

const CANARY_SHARD: u8 = 1;
const CANARY_PACKS: u8 = 2;
const CANARY_TMP: u8 = 4;

fn remove_empty_directory(parent: &OwnedFd, name: &str, path: &Path) -> Result<()> {
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => {
            sync_directory_fd(parent, path, Durability::Strict).map(|_| ())
        }
        Err(Errno::NOTEMPTY | Errno::EXIST) => Ok(()),
        Err(err) => Err(entry_error("remove", &path.join(name), err)),
    }
}

fn obstacle(path: &Path, kind: FileType) -> anyhow::Error {
    let what = if kind == FileType::Symlink {
        "a link"
    } else {
        "an unexpected entry"
    };
    anyhow!("there is {what} at {}", escaped_path(path))
}

// Count stray names too, but never look through a link.
fn count_unknown(
    dir: &OwnedFd,
    path: &Path,
    depth: u8,
    shard_name: Option<&[u8]>,
    known: &impl Fn(PackHash) -> Result<bool>,
) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    anyhow::ensure!(depth < 64, "Pack directory nesting is too deep to count");
    let mut count = 0;
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let stat = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let child_path = path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile
                if depth == 0
                    && name.to_bytes().len() == 2
                    && name.to_bytes().iter().all(u8::is_ascii_hexdigit) =>
            {
                return Err(obstacle(&child_path, FileType::RegularFile));
            }
            FileType::Directory
                if depth == 1 && name.to_str().ok().and_then(digest_from_name).is_some() =>
            {
                return Err(obstacle(&child_path, FileType::Directory));
            }
            FileType::Directory => {
                let child = open_directory_below(dir, name)?;
                count += count_unknown(
                    &child,
                    &child_path,
                    depth + 1,
                    (depth == 0).then_some(name.to_bytes()),
                    known,
                )?;
            }
            FileType::RegularFile => {
                let hash = name
                    .to_str()
                    .ok()
                    .filter(|text| Some(shard(text).as_bytes()) == shard_name)
                    .and_then(digest_from_name)
                    .map(PackHash::from_bytes);
                if !hash.map(known).transpose()?.unwrap_or(false) {
                    count += 1;
                }
            }
            other => return Err(obstacle(&child_path, other)),
        }
    }
    Ok(count)
}

fn inventory_under(
    root: &OwnedFd,
    path: &Path,
    family: ObjectFamily,
    visit: &mut impl FnMut(InventoryEntry) -> Result<()>,
) -> Result<()> {
    let dir = family.directory();
    let path = path.join(dir);
    let Some(objects) = directory_in(root, dir, &path)? else {
        return Ok(());
    };
    if matches!(family, ObjectFamily::Heads) {
        for term in rustix::fs::Dir::read_from(&objects)? {
            let term = term?;
            let Ok(component) = term.file_name().to_str() else {
                continue;
            };
            let prefix = format!("heads/{component}");
            if crate::format1::object_name::TermDirectory::parse(&prefix).is_err() {
                continue;
            }
            let term_path = path.join(component);
            let Some(fd) = directory_in(&objects, component, &term_path)? else {
                continue;
            };
            for entry in rustix::fs::Dir::read_from(&fd)? {
                let entry = entry?;
                if let Ok(name) = entry.file_name().to_str() {
                    let relative = format!("{prefix}/{name}");
                    inventory_entry(&fd, &term_path, family, name, &relative, visit)?;
                }
            }
        }
        return Ok(());
    }
    for shard in shard_names(&objects, &path)? {
        let path = path.join(&shard);
        if let Some(directory) = directory_in(&objects, &shard, &path)? {
            inventory_shard(&directory, &path, &shard, family, visit)?;
        }
    }
    Ok(())
}

fn inventory_shard(
    directory: &OwnedFd,
    path: &Path,
    shard: &str,
    family: ObjectFamily,
    visit: &mut impl FnMut(InventoryEntry) -> Result<()>,
) -> Result<()> {
    const PAGE: usize = 1024;
    let mut after = None;
    loop {
        let mut hashes = sharded_names(directory, path, shard, after, PAGE + 1)?;
        let more = hashes.len() > PAGE;
        if more {
            hashes.pop_last();
        }
        after = hashes.last().copied();
        for hash in hashes {
            let name = hex::encode(hash);
            inventory_entry(directory, path, family, &name, &name, visit)?;
        }
        if !more {
            return Ok(());
        }
    }
}

// rustix exposes the native time_t width and signedness.
#[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
fn inventory_entry(
    directory: &OwnedFd,
    path: &Path,
    family: ObjectFamily,
    name: &str,
    locator: &str,
    visit: &mut impl FnMut(InventoryEntry) -> Result<()>,
) -> Result<()> {
    if family.key(locator, 0).is_none() {
        return Ok(());
    }
    let stat = match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => stat,
        Ok(_) | Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
        Err(err) => return Err(entry_error("look at", &path.join(name), err)),
    };
    let size = u64::try_from(stat.st_size)?;
    if let Some(key) = family.key(locator, size) {
        let modified =
            jiff::Timestamp::new(stat.st_mtime as i64, i32::try_from(stat.st_mtime_nsec)?)?;
        visit(InventoryEntry {
            key,
            size,
            modified,
        })?;
    }
    Ok(())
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

/// Stop a blocking reader between blocks if its caller drops the read.
#[derive(Default)]
struct CancelRead(Arc<AtomicBool>);

impl Drop for CancelRead {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn read_block(
    reader: &mut impl Read,
    buffer: &mut [u8],
    cancelled: &AtomicBool,
) -> io::Result<usize> {
    let stopped = || io::Error::other("the object read was cancelled");
    if cancelled.load(Ordering::Relaxed) {
        return Err(stopped());
    }
    let read = reader.read(buffer)?;
    if cancelled.load(Ordering::Relaxed) {
        return Err(stopped());
    }
    Ok(read)
}

/// Read `file`, which is to be `len` bytes long, from its first byte to its
/// end into `sink`. It is read until it ends: a file that goes on past `len`
/// is not the object that was asked for ([`OtherLength`]), like one that ends
/// before. So the sink is given back with the whole object in it or not at
/// all, and no more than a part past `len` is ever read. Nothing of the bytes
/// past `len` reaches the sink. Without an expected length, read to EOF.
fn read_whole<W: Write>(
    mut file: &std::fs::File,
    len: Option<u64>,
    mut sink: W,
    cancelled: &AtomicBool,
) -> Result<(W, u64)> {
    let mut buffer = vec![0_u8; READ_LEN];
    let mut read = 0_u64;
    loop {
        let size = match read_block(&mut file, &mut buffer, cancelled) {
            Ok(0) => break,
            Ok(size) => size,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        read = read
            .checked_add(u64::try_from(size)?)
            .ok_or_else(|| anyhow!("object length overflow"))?;
        if let Some(wanted) = len
            && read > wanted
        {
            return Err(OtherLength { wanted }.into());
        }
        let part = buffer.get(..size).unwrap_or_default();
        sink.write_all(part).map_err(SinkFailed)?;
    }
    if let Some(wanted) = len
        && read != wanted
    {
        return Err(OtherLength { wanted }.into());
    }

    Ok((sink, read))
}

fn open_object_at(directory: &OwnedFd, name: &str, path: &Path) -> Result<std::fs::File> {
    let fd = openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| operation_error("open", path, Some(path), err))?;
    Ok(std::fs::File::from(fd))
}

/// Read one unchanged file and return the fingerprint to check at its name.
fn read_evidence<W: Write>(
    file: &std::fs::File,
    sink: W,
    cancelled: &AtomicBool,
) -> Result<(W, Fingerprint)> {
    let before = rustix::fs::fstat(file)?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
        bail!("not a regular file");
    }
    let (sink, read) = read_whole(file, None, sink, cancelled)?;
    let after = rustix::fs::fstat(file)?;
    let expected = fingerprint(&before);
    if u64::try_from(before.st_size)? != read || fingerprint(&after) != expected {
        bail!("the file changed while it was read");
    }
    Ok((sink, expected))
}

/// That the name of an object created only if absent is taken by other bytes.
#[derive(Debug)]
struct Taken;

impl std::fmt::Display for Taken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the name is taken by another object")
    }
}

impl std::error::Error for Taken {}

/// Create `name`, which was not there, in the directory held open as
/// `directory` (at `path`) with the bytes of `blob`, through a temporary file
/// in `tmp_directory`; see [`BlobStore::create_spooled`]. An object that took
/// the name meanwhile is confirmed (see [`confirm`]).
fn create_by_link(
    (tmp_directory, tmp_path): (&OwnedFd, &Path),
    directory: &OwnedFd,
    (path, name): (&Path, &str),
    blob: &Spooled,
    durability: Durability,
) -> Result<Fingerprint> {
    let object = path.join(name);
    let (tmp, mut file) = temporary_file(tmp_directory, tmp_path, name)?;
    let written = write_object(blob, &mut file, &object);
    if let Err(err) = written {
        let _ = unlinkat(tmp_directory, tmp.as_str(), AtFlags::empty());
        return Err(err);
    }

    let linked = match linkat(
        tmp_directory,
        tmp.as_str(),
        directory,
        name,
        AtFlags::empty(),
    ) {
        Err(err) if has_no_links(err) => {
            rename_without_replacing(tmp_directory, &tmp, directory, name)
        }
        linked => linked,
    };
    // Its own, under a name nothing else had: linked or not, it goes.
    let _ = unlinkat(tmp_directory, tmp.as_str(), AtFlags::empty());

    match linked {
        Ok(()) => {
            sync_directory_fd(directory, path, durability)?;
            // Taken once it has its name: what the name is to lead to.
            Ok(fingerprint(&rustix::fs::fstat(&file)?))
        }
        Err(Errno::EXIST) => confirm(directory, path, name, blob, durability),
        Err(err @ (Errno::NOSPC | Errno::DQUOT)) => {
            Err(destination_full("create", &object, err.into()))
        }
        Err(err) => Err(entry_error("create", &object, err)),
    }
}

// A one-shot write error at an exact test pack path, scoped to its fixture.
#[cfg(test)]
static SPACE_FAILURE: Mutex<Option<(PathBuf, Errno)>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn fail_space_write_at(path: PathBuf, errno: Errno) {
    *locked(&SPACE_FAILURE) = Some((path, errno));
}

#[cfg(test)]
fn injected_space_failure(path: &Path) -> Option<Errno> {
    let mut failure = locked(&SPACE_FAILURE);
    if failure.as_ref().is_some_and(|(at, _)| at == path) {
        failure.take().map(|(_, err)| err)
    } else {
        None
    }
}

fn write_object(blob: &Spooled, file: &mut std::fs::File, path: &Path) -> Result<()> {
    #[cfg(test)]
    if let Some(err) = injected_space_failure(path) {
        return Err(destination_write_error("write", path, err.into()));
    }
    blob.write_to(file).map_err(|err| {
        if err
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<ScratchFileError>)
        {
            err.into()
        } else {
            destination_write_error("write", path, err)
        }
    })?;
    sync_object(file).map_err(|err| destination_write_error("sync", path, err))
}

fn destination_write_error(action: &str, path: &Path, err: io::Error) -> anyhow::Error {
    if matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
        destination_full(action, path, err)
    } else {
        anyhow::Error::new(err).context(format!("cannot {action} {}", escaped_path(path)))
    }
}

fn destination_full(action: &str, path: &Path, err: io::Error) -> anyhow::Error {
    anyhow::Error::new(err).context(format!(
        "the destination disk or quota is out of space: make more space available without removing \
         backup data, then rerun the command. Cannot {action} {}",
        escaped_path(path)
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Shortage {
    pub quota: bool,
    pub object_bytes: u64,
    pub missing_bytes: Option<u64>,
}

impl LocalStore {
    fn describe_space_failure(&self, err: anyhow::Error, object_bytes: u64) -> anyhow::Error {
        let Some(quota) = err
            .chain()
            .find_map(|cause| {
                if cause.is::<ScratchFileError>()
                    || cause
                        .downcast_ref::<io::Error>()
                        .and_then(io::Error::get_ref)
                        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<ScratchFileError>)
                {
                    return Some(None);
                }
                let raw = cause
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error)
                    .or_else(|| {
                        cause
                            .downcast_ref::<Errno>()
                            .map(|errno| errno.raw_os_error())
                    });
                match raw {
                    Some(libc::EDQUOT) => Some(Some(true)),
                    Some(libc::ENOSPC) => Some(Some(false)),
                    _ => None,
                }
            })
            .flatten()
        else {
            return err;
        };
        *locked(&self.shortage) = Some(Shortage {
            quota,
            object_bytes,
            missing_bytes: None,
        });
        err.context(format!(
            "The destination ran out of disk or quota space while storing a {object_bytes}-byte object. Earlier versions already stored here were left in place"
        ))
    }
}

/// Whether `err` is a filesystem saying that it has no hard links.
fn has_no_links(err: Errno) -> bool {
    matches!(err, Errno::PERM | Errno::NOSYS | Errno::MLINK | Errno::XDEV) || is_unsupported(err)
}

/// Whether `err` says that the filesystem has no such operation. (`ENOTSUP`
/// and `EOPNOTSUPP` are one error on some systems and two on others.)
fn is_unsupported(err: Errno) -> bool {
    err == Errno::NOTSUP || err == Errno::OPNOTSUPP
}

/// Give the temporary file `tmp` the name `name`, only if nothing has it, where
/// a filesystem has no hard links: a rename that does not replace, which the
/// filesystem has to know. Nothing is written under the name otherwise.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_without_replacing(
    tmp_directory: &OwnedFd,
    tmp: &str,
    directory: &OwnedFd,
    name: &str,
) -> rustix::io::Result<()> {
    rustix::fs::renameat_with(
        tmp_directory,
        tmp,
        directory,
        name,
        rustix::fs::RenameFlags::NOREPLACE,
    )
}

/// Where there is no rename that does not replace, an object cannot be
/// created without links.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn rename_without_replacing(
    _tmp_directory: &OwnedFd,
    _tmp: &str,
    _directory: &OwnedFd,
    _name: &str,
) -> rustix::io::Result<()> {
    Err(Errno::NOTSUP)
}

/// Whether something has the name `name` in `directory` (it is at `path`).
fn exists_at(directory: &OwnedFd, name: &str, path: &Path) -> Result<bool> {
    match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(entry_error("look at", path, err)),
    }
}

/// Whether what has the name `name` in `directory` (at `path`) is a file, and
/// not a link; an error where nothing has it.
fn regular_file_at(directory: &OwnedFd, name: &str, path: &Path) -> Result<bool> {
    let stat = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|err| entry_error("look at", path, err))?;
    Ok(FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
}

/// Take the object `name` in `directory` (at `path`) as `blob` if it has
/// exactly its bytes, once it and its name are on disk; [`Taken`] if it has
/// other bytes or is not a file.
/// What tells a file that was looked at from one that changed meanwhile, or
/// another one: its device, file number, size and times (not the time it was
/// read at).
type Fingerprint = [i128; 7];

fn fingerprint(stat: &rustix::fs::Stat) -> Fingerprint {
    // The types of these differ from one system to the other; every one of
    // them fits.
    [
        i128::from(stat.st_dev),
        i128::from(stat.st_ino),
        i128::from(stat.st_size),
        i128::from(stat.st_mtime),
        i128::from(stat.st_mtime_nsec),
        i128::from(stat.st_ctime),
        i128::from(stat.st_ctime_nsec),
    ]
}

/// Whether the name `name` in `directory` (found again; at `path`) still
/// leads to the file that was created or confirmed there, as it was then.
fn still_named(
    directory: Option<&OwnedFd>,
    name: &str,
    path: &Path,
    expected: Fingerprint,
) -> Result<()> {
    let replaced = || {
        anyhow!(
            "{} no longer names the same unchanged file",
            escaped_path(path)
        )
    };
    let Some(directory) = directory else {
        return Err(replaced());
    };
    match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named) if fingerprint(&named) == expected => Ok(()),
        Ok(_) | Err(Errno::NOENT) => Err(replaced()),
        Err(err) => Err(entry_error("look at", path, err)),
    }
}

/// Take the object that is at `name` in `directory` (at `path`) for `blob`
/// when it has exactly its bytes: it and its directory are synced again.
/// Gives the fingerprint of the file, for the caller to check that the name
/// still leads to it as it was. Another object is [`Taken`]; one that changed
/// while it was compared is an error, which says nothing of it either way.
fn confirm(
    directory: &OwnedFd,
    path: &Path,
    name: &str,
    blob: &Spooled,
    durability: Durability,
) -> Result<Fingerprint> {
    let object = path.join(name);
    // A link is not the object, whatever it leads to.
    let fd = match openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) if !regular_file_at(directory, name, &object)? => return Err(Taken.into()),
        Err(err) => return Err(operation_error("read", &object, Some(&object), err)),
    };
    // What it is, and how long, are told by the one look that the
    // comparison is checked against: nothing changes between them.
    let stat = rustix::fs::fstat(&fd)?;
    let opened = fingerprint(&stat);
    let file = std::fs::File::from(fd);
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || u64::try_from(stat.st_size).ok() != Some(blob.digest().len)
    {
        return Err(Taken.into());
    }
    let mut compared = Compared {
        file,
        differs: false,
    };
    blob.write_to(&mut compared)
        .map_err(|err| anyhow!("cannot read {}: {err}", escaped_path(&object)))?;
    let Compared { mut file, differs } = compared;
    let mut past = [0_u8; 1];
    let other = differs || file.read(&mut past)? != 0;
    // A file written to while it was compared is neither taken nor said to
    // be another object: what it is was not seen.
    let changed = || anyhow!("{} changed while it was compared", escaped_path(&object));
    if fingerprint(&rustix::fs::fstat(&file)?) != opened {
        return Err(changed());
    }
    if other {
        return Err(Taken.into());
    }
    sync_object(&file).map_err(|err| destination_write_error("sync", &object, err))?;
    sync_directory_fd(directory, path, durability)?;
    if fingerprint(&rustix::fs::fstat(&file)?) != opened {
        return Err(changed());
    }
    Ok(opened)
}

/// Compares what is written to it with what `file` holds from where it is on.
struct Compared {
    file: std::fs::File,
    differs: bool,
}

impl Write for Compared {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.differs {
            let mut held = vec![0_u8; bytes.len()];
            match self.file.read_exact(&mut held) {
                Ok(()) => self.differs = held != bytes,
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => self.differs = true,
                Err(err) => return Err(err),
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Remove the temporary files in the staging directory `.tmp` below `root`
/// (at `path`) that were last written more than `idle` ago; see
/// [`BlobStore::sweep_exclusive`]. Gives how many were removed.
fn sweep_in(root: &OwnedFd, path: &Path, idle: std::time::Duration) -> Result<usize> {
    let directory = match open_directory_below(root, TMP_DIR) {
        Ok(directory) => directory,
        Err(Errno::NOENT) => return Ok(0),
        Err(err) => return Err(directory_error("open", path, err)),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| i128::from(since.as_secs()));
    let idle = i128::from(idle.as_secs());
    let mut removed = 0;
    for name in entries_at(&directory, path)? {
        // Only what `temporary_file` names: `.{name}.{pid}.{seq}.tmp`.
        if !is_temporary_name(&name) {
            continue;
        }
        let Ok(name) = String::from_utf8(name) else {
            continue;
        };
        let stat = match rustix::fs::statat(&directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(err) => return Err(entry_error("look at", &path.join(&name), err)),
        };
        // The type of the time differs from one system to the other.
        let written = i128::from(stat.st_mtime);
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || now - written <= idle {
            continue;
        }
        match unlinkat(&directory, name.as_str(), AtFlags::empty()) {
            Ok(()) => removed += 1,
            Err(Errno::NOENT) => {}
            Err(err) => {
                return Err(entry_error("remove", &path.join(&name), err));
            }
        }
    }
    Ok(removed)
}

/// The names of the entries of the directory held open as `directory` (at
/// `path`), as bytes, but for `.` and `..`: read from the directory that was
/// opened, wherever its path leads meanwhile.
fn entries_at(directory: &OwnedFd, path: &Path) -> Result<Vec<Vec<u8>>> {
    let listing =
        rustix::fs::Dir::read_from(directory).map_err(|err| directory_error("list", path, err))?;
    let mut names = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|err| directory_error("list", path, err))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    Ok(names)
}

/// A pack's shard is the first two hex digits of its hash.
fn shard(name: &str) -> &str {
    name.get(..2).unwrap_or(name)
}

/// List digest-named objects in their shards, using the same names and file types as
/// `head`. A shard that cannot be read fails the entire listing.
fn sharded_under(root: &OwnedFd, root_path: &Path, dir: &str) -> Result<Vec<BlobDigest>> {
    let path = root_path.join(dir);
    let Some(objects) = directory_in(root, dir, &path)? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for shard in shard_names(&objects, &path)? {
        let path = path.join(&shard);
        let Some(directory) = directory_in(&objects, &shard, &path)? else {
            continue;
        };
        for hash in sharded_names(&directory, &path, &shard, None, usize::MAX)? {
            let name = hex::encode(hash);
            match rustix::fs::statat(&directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                    found.push(BlobDigest {
                        hash,
                        len: u64::try_from(stat.st_size)?,
                    });
                }
                Ok(_) | Err(Errno::NOENT | Errno::NOTDIR) => {}
                Err(err) => return Err(entry_error("look at", &path.join(&name), err)),
            }
        }
    }
    Ok(found)
}

/// Collect canonical names in order, with room for one page at a time
/// in the inventory. Reopen by the canonical spelling to match object reads.
fn sharded_names(
    directory: &OwnedFd,
    path: &Path,
    shard: &str,
    after: Option<[u8; 32]>,
    limit: usize,
) -> Result<BTreeSet<[u8; 32]>> {
    let unreadable = |err| directory_error("list", path, err);
    let mut hashes = BTreeSet::new();
    for entry in rustix::fs::Dir::read_from(directory).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name.len() != 64 {
            continue;
        }
        let name = name.to_ascii_lowercase();
        if let Some(hash) = name
            .starts_with(shard)
            .then(|| digest_from_name(&name))
            .flatten()
            && after.is_none_or(|after| hash > after)
        {
            hashes.insert(hash);
            if hashes.len() > limit {
                hashes.pop_last();
            }
        }
    }
    Ok(hashes)
}

/// The directory `name` in the directory held open as `parent`, held open
/// too; none where there is no directory of that name.
fn directory_in(parent: &OwnedFd, name: &str, path: &Path) -> Result<Option<OwnedFd>> {
    match open_directory_below(parent, name) {
        Ok(directory) => Ok(Some(directory)),
        Err(err) if not_a_directory(err) => Ok(None),
        Err(err) => Err(directory_error("open", path, err)),
    }
}

/// The shard directories that the entries of the directory held open as
/// `directory` name, each once and in lowercase, as an id has them: two
/// hex digits from a pack hash.
fn shard_names(directory: &OwnedFd, path: &Path) -> Result<BTreeSet<String>> {
    let unreadable = |err| directory_error("list", path, err);
    let mut shards = BTreeSet::new();
    for entry in rustix::fs::Dir::read_from(directory).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        if let Ok(name) = entry.file_name().to_str()
            && name.len() == 2
            && name.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            shards.insert(name.to_ascii_lowercase());
        }
    }
    Ok(shards)
}

/// Whether `name` is one [`temporary_file`] gives: `.{name}.{pid}.{seq}.tmp`,
/// with a name of an object that is not empty and the numbers in digits.
fn is_temporary_name(name: &[u8]) -> bool {
    let Some(inner) = name
        .strip_prefix(b".")
        .and_then(|name| name.strip_suffix(b".tmp"))
    else {
        return false;
    };
    let mut parts = inner.rsplitn(3, |byte| *byte == b'.');
    let number = |part: Option<&[u8]>| {
        part.is_some_and(|part| !part.is_empty() && part.iter().all(u8::is_ascii_digit))
    };
    number(parts.next())
        && number(parts.next())
        && parts.next().is_some_and(|object| !object.is_empty())
}

/// How many names a temporary file is tried under before giving up.
const TMP_TRIES: u32 = 64;

/// Make a temporary file for the object `name` in the directory held open as
/// `directory` (at `path`), under a name that nothing had: one that is taken
/// belongs to someone else (another writer, or one that was stopped), and is
/// neither written to nor removed. Gives its name and the file.
fn temporary_file(directory: &OwnedFd, path: &Path, name: &str) -> Result<(String, std::fs::File)> {
    for _ in 0..TMP_TRIES {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = format!(".{name}.{}.{seq}.tmp", std::process::id());
        match openat(
            directory,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o666),
        ) {
            Ok(fd) => return Ok((tmp, std::fs::File::from(fd))),
            Err(Errno::EXIST) => {}
            Err(err @ (Errno::NOSPC | Errno::DQUOT)) => {
                return Err(destination_full("make a file in", path, err.into()));
            }
            Err(err) => return Err(directory_error("make a file in", path, err)),
        }
    }

    Err(anyhow!(
        "no name for a temporary file is free in {}",
        escaped_path(path)
    ))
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
    std::fs::create_dir_all(root).map_err(|err| {
        if matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
            destination_full("make", root, err)
        } else {
            err.into()
        }
    })?;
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

/// The part of a path that is there, held open, and the rest of it, which is
/// not.
#[derive(Debug)]
pub struct Existing {
    /// The longest part of the path that is there, as it is spelled.
    there: PathBuf,
    /// That directory, held open from the first look: where it leads, which
    /// directory it is and where the rest is made all come from this one.
    directory: OwnedFd,
    /// Where that directory is, its links followed.
    resolved: PathBuf,
    /// Which directory it is: its device and number.
    identity: (u64, u64),
    /// The names of the directories that are not there, in order.
    missing: Vec<std::ffi::OsString>,
}

impl Existing {
    /// Where the whole path leads: what is not there is made as it is
    /// spelled, below where the part that is there leads.
    #[must_use]
    pub fn resolved_path(&self) -> PathBuf {
        let mut path = self.resolved.clone();
        path.extend(&self.missing);
        path
    }

    /// Which directory the part that is there is, if it is the whole path.
    #[must_use]
    pub fn identity(&self) -> Option<(u64, u64)> {
        self.missing.is_empty().then_some(self.identity)
    }
}

/// Split `path` into the part that is there, opened, and the names that are
/// not. A relative path starts where the process is.
///
/// # Errors
/// When a part of it cannot be looked at, when the part that is there is a
/// link that leads nowhere (where it leads cannot be told) or is not a
/// directory, when a name that is not there is `..` (what it is made under
/// would not be the place that was looked at), and when the directory that
/// was opened is not the one at the path it was found to be at (the path was
/// changed meanwhile).
pub fn existing_part(path: &Path) -> Result<Existing> {
    use std::os::unix::fs::MetadataExt;
    let mut there = PathBuf::new();
    let mut missing = Vec::new();
    for component in path.components() {
        if missing.is_empty() {
            let next = there.join(component);
            match std::fs::symlink_metadata(&next) {
                Ok(_) => {
                    there = next;
                    continue;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(anyhow!("cannot look at {}: {err}", next.display())),
            }
        }
        match component {
            std::path::Component::Normal(name) => missing.push(name.to_os_string()),
            std::path::Component::CurDir => {}
            _ => {
                return Err(anyhow!(
                    "{} goes up (`..`) below {}, which is not there",
                    path.display(),
                    there.display()
                ));
            }
        }
    }
    if there.as_os_str().is_empty() {
        there = PathBuf::from(".");
    }

    let directory = open_directory_at(rustix::fs::CWD, &there).map_err(|err| match err {
        Errno::NOENT => anyhow!("{} is a link to what is not there", there.display()),
        Errno::NOTDIR => anyhow!("{} is not a directory", there.display()),
        err => directory_error("open", &there, err),
    })?;
    let file = std::fs::File::from(directory);
    let held = file.metadata()?;
    let identity = (held.dev(), held.ino());
    let resolved = std::fs::canonicalize(&there)
        .map_err(|err| anyhow!("cannot look at {}: {err}", there.display()))?;
    let found = std::fs::metadata(&resolved)
        .map_err(|err| anyhow!("cannot look at {}: {err}", resolved.display()))?;
    if (found.dev(), found.ino()) != identity {
        return Err(anyhow!(
            "{} changed while it was looked at",
            there.display()
        ));
    }
    Ok(Existing {
        there,
        directory: OwnedFd::from(file),
        resolved,
        identity,
        missing,
    })
}

/// Make the directories `existing` says are missing, and then `more` (each a
/// name), each in the one before, starting in the directory that is there,
/// held open since it was looked at: everything is made below it, wherever
/// its path leads meanwhile. A directory that is found in the way is used
/// only if it is one (not a link). The name of each directory on the way is
/// put on disk, from the top down, also of those that were there already
/// (an earlier try may have made one and failed to sync its name, and nothing
/// else says so now), both on the path as it is spelled and on the path it
/// leads to. Whatever this makes is the directory of a destination that is
/// added, which a store then never makes.
///
/// # Errors
/// When a name in `more` is not one name, when a directory cannot be made,
/// opened or synced (a filesystem that has no sync for a directory is taken
/// at its word). A directory above the part that is there that cannot be
/// opened is skipped.
pub fn make_directories_in(existing: Existing, more: &[&std::ffi::OsStr]) -> Result<()> {
    make_directories_held(existing, more).map(|_| ())
}

/// [`make_directories_in`], which gives the last directory that it made or
/// found, held open, and the one it is in (the directory that is there, when
/// nothing was made).
fn make_directories_held(
    existing: Existing,
    more: &[&std::ffi::OsStr],
) -> Result<(Option<OwnedFd>, OwnedFd)> {
    for name in more {
        // One name, spelled as it is: `link/` or `link/.` would be read as
        // `link` and followed through it.
        let mut components = Path::new(name).components();
        let one = matches!(
            (components.next(), components.next()),
            (Some(std::path::Component::Normal(only)), None) if only == *name
        );
        if !one {
            return Err(anyhow!(
                "{} is not the name of a directory",
                Path::new(name).display()
            ));
        }
    }

    // The names that lead to the part that is there, both ways.
    for way in [&existing.there, &existing.resolved] {
        let mut above: Vec<&Path> = way
            .ancestors()
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
        above.reverse();
        for path in above {
            let parent = parent_of(path);
            if parent == path {
                continue;
            }
            match std::fs::File::open(parent) {
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {}
                _ => sync_directory(parent)?,
            }
        }
    }

    let Existing {
        there: mut path,
        mut directory,
        missing,
        ..
    } = existing;
    let names = missing
        .iter()
        .map(std::ffi::OsString::as_os_str)
        .chain(more.iter().copied());
    let mut parent = None;
    for name in names {
        let next_path = path.join(name);
        match mkdirat(&directory, name, Mode::from_raw_mode(0o777)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err @ (Errno::NOSPC | Errno::DQUOT)) => {
                return Err(destination_full("make", &next_path, err.into()));
            }
            Err(err) => return Err(entry_error("make", &next_path, err)),
        }
        let next = openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| directory_error("open", &next_path, err))?;
        sync_directory_fd(&directory, &path, Durability::Lenient)?;
        parent = Some(std::mem::replace(&mut directory, next));
        path = next_path;
    }
    sync_directory_fd(&directory, &path, Durability::Lenient)?;
    Ok((parent, directory))
}

/// Make `directory` with every directory that leads to it, through
/// [`make_directories_in`].
///
/// # Errors
/// See [`existing_part`] and [`make_directories_in`].
pub fn make_directory_on_disk(directory: &Path) -> Result<()> {
    make_directories_in(existing_part(directory)?, &[])
}

/// Put the entries of `directory` on disk.
///
/// A filesystem that has no such thing for a directory (some network and FUSE
/// mounts) says so, and that is not a failure of the store: what it keeps of a
/// name is then its own business.
fn sync_directory(directory: &Path) -> Result<()> {
    let file = match std::fs::File::open(directory) {
        Ok(file) => file,
        Err(err) if cannot_be_asked_of_a_directory(&err) => return Ok(()),
        Err(err) => {
            return Err(anyhow!(
                "cannot sync the directory {}: {err}",
                escaped_path(directory)
            ));
        }
    };
    match crate::utils::durability::sync(&file).map_err(io::Error::from) {
        Ok(()) => Ok(()),
        Err(err) if cannot_be_asked_of_a_directory(&err) => Ok(()),
        Err(err) => Err(destination_write_error(
            "sync the directory",
            directory,
            err,
        )),
    }
}

/// Whether `err` is a filesystem saying that a directory cannot be synced, as
/// opposed to a sync that failed.
fn cannot_be_asked_of_a_directory(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported)
}

impl LocalStore {
    pub(super) async fn format1_entries(
        &self,
        prefix: &str,
        before: Option<&super::format1::Entry>,
        limit: usize,
    ) -> Result<Vec<super::format1::Entry>> {
        let prefix = prefix.to_owned();
        let before = before.cloned();
        self.blocking(move |store| {
            let Some(root) = store.open_root_to_read()? else {
                return Ok(Vec::new());
            };
            let components: Vec<_> = prefix.split('/').map(str::to_owned).collect();
            let path = store.path_for_components(&components);
            let mut fd = root;
            for component in &components {
                fd = match open_directory_below(&fd, component.as_str()) {
                    Ok(next) => next,
                    Err(Errno::NOENT) if prefix == "heads" => return Ok(Vec::new()),
                    Err(err) => return Err(directory_error("open", &path, err)),
                };
            }
            format1_window(&fd, &path, Some(&prefix), before.as_ref(), limit)
        })
        .await
    }

    pub(super) async fn format1_namespace_exists(&self) -> Result<bool> {
        self.blocking(move |store| {
            let (base, _) = store.open_base()?;
            let name = store.root.file_name().context("Invalid backup namespace")?;
            match rustix::fs::statat(&base, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(_) => Ok(true),
                Err(Errno::NOENT) => Ok(false),
                Err(err) => Err(entry_error("look at", &store.root, err)),
            }
        })
        .await
    }

    pub(super) async fn format1_namespaces(
        &self,
        before: Option<&super::format1::Entry>,
        limit: usize,
    ) -> Result<Vec<super::format1::Entry>> {
        let before = before.cloned();
        self.blocking(move |store| {
            let (fd, path) = store.open_base()?;
            format1_window(&fd, path, None, before.as_ref(), limit)
        })
        .await
    }
}

fn format1_window(
    fd: &OwnedFd,
    path: &Path,
    prefix: Option<&str>,
    before: Option<&super::format1::Entry>,
    limit: usize,
) -> Result<Vec<super::format1::Entry>> {
    use super::format1::{Entry, Window, namespace_name};
    use std::os::unix::ffi::OsStrExt as _;

    let mut window = Window::new(before, limit);
    let unreadable = |err| directory_error("list", path, err);
    for item in rustix::fs::Dir::read_from(fd).map_err(unreadable)? {
        let item = item.map_err(unreadable)?;
        let name = item.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let Ok(text) = name.to_str() else {
            if let Some(prefix) = prefix {
                let child = std::ffi::OsStr::from_bytes(name.to_bytes());
                window.add(Entry {
                    path: format!("{prefix}/{}", escaped_path(Path::new(child))),
                    directory: false,
                    unreadable: true,
                    stamp: None,
                });
            }
            continue;
        };
        if prefix.is_none() && !namespace_name(text) {
            continue;
        }
        let directory = item.file_type() == FileType::Directory
            || (item.file_type() == FileType::Unknown
                && rustix::fs::statat(fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|stat| {
                    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
                }));
        if prefix.is_none() && !directory {
            continue;
        }
        window.add(Entry {
            path: prefix.map_or_else(|| text.to_owned(), |prefix| format!("{prefix}/{text}")),
            directory,
            unreadable: false,
            stamp: None,
        });
    }
    Ok(window.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::testing::{Stepper, stepping_runtime},
        storage::{contract, test_head, test_head_name, test_namespace},
    };
    use anyhow::Context;
    use std::time::Duration;

    fn store() -> Result<(tempfile::TempDir, LocalStore)> {
        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path());
        Ok((dir, store))
    }

    #[tokio::test]
    async fn prune_delete_refuses_links_instead_of_unlinking_or_following_them() -> Result<()> {
        let root = tempfile::tempdir()?;
        let elsewhere = tempfile::tempdir()?;
        let store = LocalStore::new(root.path());
        let key = test_head(1)?;
        let head = store.object_path(&key);
        let heads = head.parent().context("head directory")?;
        let target = elsewhere.path().join("1");
        std::fs::write(&target, b"outside the namespace")?;

        std::fs::create_dir_all(heads)?;
        std::os::unix::fs::symlink(&target, &head)?;
        assert!(
            store
                .delete_batch(std::slice::from_ref(&key))
                .await
                .is_err()
        );
        assert!(std::fs::symlink_metadata(&head)?.is_symlink());
        std::fs::remove_file(&head)?;
        std::fs::remove_dir(heads)?;

        std::os::unix::fs::symlink(elsewhere.path(), heads)?;
        assert!(store.delete_batch(&[key]).await.is_err());
        assert_eq!(std::fs::read(&target)?, b"outside the namespace");
        Ok(())
    }

    #[tokio::test]
    async fn prune_delete_refuses_directories_and_pipes() -> Result<()> {
        use std::os::unix::fs::FileTypeExt as _;
        let (root, store) = store()?;
        let key = test_head(7)?;
        let head = store.object_path(&key);
        let heads = head.parent().context("head directory")?;
        std::fs::create_dir_all(heads)?;
        std::fs::create_dir(&head)?;
        assert!(
            store
                .delete_batch(std::slice::from_ref(&key))
                .await
                .is_err()
        );
        assert!(head.is_dir());
        std::fs::remove_dir(&head)?;
        let made = std::process::Command::new("mkfifo").arg(&head).status()?;
        assert!(made.success());
        assert!(
            store
                .delete_batch(std::slice::from_ref(&key))
                .await
                .is_err()
        );
        assert!(std::fs::symlink_metadata(&head)?.file_type().is_fifo());
        std::fs::remove_file(&head)?;
        store.delete_batch(&[key]).await?;
        assert!(root.path().exists());
        Ok(())
    }

    #[tokio::test]
    async fn a_replaced_parent_does_not_confirm_archival_absence() -> Result<()> {
        let (_root, store) = store()?;
        let key = ObjectKey::CatalogPiece(crate::utils::hash::BlobDigest::of(b"piece"));
        store
            .create_spooled(&key, &Spooled::of(b"piece".to_vec()))
            .await?;
        let object = store.object_path(&key);
        let shard = object.parent().context("shard")?;
        let away = shard.with_extension("away");
        let result = store.unlink_object_with(&key, || {
            std::fs::rename(shard, &away)?;
            std::fs::create_dir(shard)?;
            std::fs::hard_link(away.join(object.file_name().context("name")?), &object)?;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(&object)?, b"piece");
        Ok(())
    }

    #[tokio::test]
    async fn one_obstructed_delete_does_not_hold_back_its_neighbor() -> Result<()> {
        let (_root, store) = store()?;
        let keys = [test_head(40)?, test_head(41)?];
        for key in &keys {
            store
                .create_spooled(key, &Spooled::of(b"head".to_vec()))
                .await?;
        }
        let obstructed = store.object_path(keys.get(1).context("second key")?);
        std::fs::remove_file(&obstructed)?;
        std::fs::create_dir(&obstructed)?;
        assert_eq!(store.delete_batch_confirmed(&keys).await?, [true, false]);
        assert!(
            !store
                .object_path(keys.first().context("first key")?)
                .exists()
        );
        assert!(obstructed.is_dir());
        Ok(())
    }

    #[tokio::test]
    async fn archival_delete_keeps_each_failure_reason() -> Result<()> {
        let (_root, store) = store()?;
        let key = test_head(42)?;
        store
            .create_spooled(&key, &Spooled::of(b"head".to_vec()))
            .await?;
        let object = store.object_path(&key);
        std::fs::remove_file(&object)?;
        std::fs::create_dir(&object)?;
        let results = store.delete_batch_reasons(&[key]).await?;
        assert!(results.first().is_some_and(|reason| {
            reason
                .as_deref()
                .is_some_and(|text| text.contains("not a regular object"))
        }));
        Ok(())
    }

    #[test]
    fn absent_parent_confirms_absence_after_sync() -> Result<()> {
        let (_root, store) = store()?;
        let key = ObjectKey::CatalogPiece(crate::utils::hash::BlobDigest::of(b"absent"));
        assert!(store.open_root_to_read()?.is_some());
        store.unlink_object(&key)?;
        Ok(())
    }

    /// The directories whose names this store has put on disk, in order, and
    /// how many it made above its root that still wait for that.
    fn named(store: &LocalStore) -> (Vec<PathBuf>, usize) {
        let mut synced: Vec<PathBuf> = locked(&store.names.synced).iter().cloned().collect();
        synced.sort();
        (synced, locked(&store.names.made).len())
    }

    fn head_directories(root: &Path) -> Result<Vec<PathBuf>> {
        Ok(vec![
            root.to_owned(),
            root.join(TMP_DIR),
            root.join("heads"),
            root.join(test_head_name(1)?.directory.to_string()),
        ])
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

        store.create_bytes(&test_head(1)?, b"one").await?;
        let first = head_directories(&root)?;
        assert_eq!(named(&store), (first.clone(), 0));

        // Another object in the same place, one at the root, and one written
        // through a copy of the store: nothing new to name.
        store.create_bytes(&test_head(2)?, b"two").await?;
        store
            .create_bytes(&ObjectKey::Format1Marker, b"marker")
            .await?;
        store.clone().create_bytes(&test_head(3)?, b"three").await?;
        assert_eq!(named(&store), (first.clone(), 0));

        let manifest = Spooled::of(b"manifest".to_vec());
        let hash = hex::encode(manifest.digest().hash);
        store
            .create_spooled(&ObjectKey::CatalogManifest(manifest.digest()), &manifest)
            .await?;
        let mut second = first;
        let manifests = root.join("catalog-manifests");
        second.push(manifests.clone());
        second.push(manifests.join(hash.get(..2).ok_or_else(|| anyhow!("missing shard"))?));
        second.sort_unstable();
        assert_eq!(named(&store), (second, 0));
        Ok(())
    }

    /// An object is stored in a directory that is held open, so that its name
    /// can be synced there: where the directory cannot be opened, `put` fails
    /// and nothing is written in it.
    #[tokio::test]
    async fn an_object_whose_directory_cannot_be_opened_is_not_stored() -> Result<()> {
        let (dir, store) = store()?;
        let shard = dir.path().join("heads");
        std::fs::create_dir_all(&shard)?;
        // Entries can be made in it, and it cannot be opened.
        set_mode(&shard, 0o300)?;

        let stored = store.create_bytes(&test_head(1)?, b"one").await;
        set_mode(&shard, 0o700)?;

        let Err(err) = stored else {
            return Err(anyhow!("stored in a directory that cannot be opened"));
        };
        assert!(format!("{err:#}").contains("cannot open"), "{err:#}");
        let uid = rustix::process::geteuid().as_raw();
        assert!(
            format!("{err:#}").ends_with(&format!(":\n{}", escaped_path(&shard)))
                && format!("{err:#}").contains(&format!("uid {uid}")),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&shard)?.count(), 0);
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
        let shard = root.join(test_head_name(1)?.directory.to_string());
        store.create_spooled(&test_head(1)?, &spooled).await?;
        assert_eq!(std::fs::read(shard.join("00000000000000000001"))?, bytes);
        assert_eq!(named(&store), (head_directories(&root)?, 0));

        // Entries can be made in it, and it cannot be opened.
        set_mode(&shard, 0o300)?;
        let stored = store.create_spooled(&test_head(2)?, &spooled).await;
        set_mode(&shard, 0o700)?;
        let Err(err) = stored else {
            return Err(anyhow!("stored in a directory that cannot be opened"));
        };
        assert!(format!("{err:#}").contains("cannot open"), "{err:#}");
        assert!(!shard.join("00000000000000000002").exists());

        // What cannot be put in place leaves no temporary file.
        std::fs::create_dir_all(shard.join("00000000000000000004").join("taken"))?;
        assert!(
            store
                .create_spooled(&test_head(4)?, &spooled)
                .await
                .is_err()
        );
        let mut left: Vec<_> = std::fs::read_dir(&shard)?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        left.sort();
        assert_eq!(left, ["00000000000000000001", "00000000000000000004"]);
        std::fs::remove_dir_all(shard.join("00000000000000000004"))?;

        // Nothing can be made in it (unless everything can, by this user).
        set_mode(&shard, 0o500)?;
        let stored = store.create_spooled(&test_head(3)?, &spooled).await;
        set_mode(&shard, 0o700)?;
        if let Err(err) = stored {
            let uid = rustix::process::geteuid().as_raw();
            assert!(
                format!("{err:#}").contains(&escaped_path(&shard))
                    && format!("{err:#}").contains(&format!("uid {uid}")),
                "{err:#}"
            );
            let mut left: Vec<_> = std::fs::read_dir(&shard)?
                .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
                .collect();
            left.sort();
            assert_eq!(left, ["00000000000000000001"]);
        }

        Ok(())
    }

    /// The directory of a destination is made with every directory that leads
    /// to it, and is there afterwards; one that is there is left as it is.
    #[test]
    fn a_destination_directory_is_made_with_what_leads_to_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let deep = dir.path().join("fresh").join("deep").join("dest");
        make_directory_on_disk(&deep)?;
        assert!(deep.is_dir());
        std::fs::write(deep.join("kept"), b"kept")?;
        make_directory_on_disk(&deep)?;
        assert_eq!(std::fs::read(deep.join("kept"))?, b"kept");

        // Nothing is made in a directory that can be written to and not
        // opened: the name of what is made in it could not be synced.
        let unopenable = dir.path().join("write-only");
        std::fs::create_dir(&unopenable)?;
        set_mode(&unopenable, 0o300)?;
        let opens = std::fs::File::open(&unopenable).is_ok();
        let made = make_directory_on_disk(&unopenable.join("dest"));
        set_mode(&unopenable, 0o700)?;
        if !opens {
            let err = made
                .err()
                .ok_or_else(|| anyhow!("a name that cannot be synced was counted on"))?;
            assert!(format!("{err:#}").contains("cannot open"), "{err:#}");
            assert!(!unopenable.join("dest").exists());
        }

        // What is added below is one name, spelled as it is.
        for name in ["../sibling", "link/", "link/.", ""] {
            let existing = existing_part(dir.path())?;
            assert!(
                make_directories_in(existing, &[std::ffi::OsStr::new(name)]).is_err(),
                "{name:?}"
            );
        }

        // Nothing is made below a name that is not there by going up from it:
        // it would not be below the place that was looked at.
        let up = dir.path().join("missing").join("..").join("elsewhere");
        let err = make_directory_on_disk(&up)
            .err()
            .ok_or_else(|| anyhow!("made through `..` below what is not there"))?;
        assert!(format!("{err:#}").contains("goes up"), "{err:#}");
        assert!(!dir.path().join("missing").exists());

        // A link to what is not there does not tell where it leads.
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling)?;
        let err = make_directory_on_disk(&dangling.join("dest"))
            .err()
            .ok_or_else(|| anyhow!("made through a link to what is not there"))?;
        assert!(
            format!("{err:#}").contains("a link to what is not there"),
            "{err:#}"
        );
        assert!(!dir.path().join("gone").exists());

        // A file on the way is not a directory to make anything in.
        let blocked = dir.path().join("file");
        std::fs::write(&blocked, b"in the way")?;
        assert!(make_directory_on_disk(&blocked.join("dest")).is_err());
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
            stored.push(store.create_bytes(&test_head(1)?, b"one").await);
            stored.push(store.clone().create_bytes(&test_head(1)?, b"head").await);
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
        let again = store.create_bytes(&test_head(1)?, b"one").await;
        set_mode(dir.path(), 0o700)?;
        again?;
        let synced = head_directories(&root)?;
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
        let stored = new.create_bytes(&test_head(1)?, b"one").await;
        set_mode(&above, 0o700)?;
        assert!(stored.is_err());
        assert_eq!(named(&new), (Vec::new(), 0));

        // A shard directory into the root.
        let (dir, store) = store()?;
        set_mode(dir.path(), 0o300)?;
        let stored = store.create_bytes(&test_head(1)?, b"one").await;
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
        // A read may come from the cache: a pack is created again to be synced.
        contract::check(&store, false).await
    }

    #[tokio::test]
    async fn catalog_objects_use_their_shards_and_keep_foreign_bytes() -> Result<()> {
        let (dir, store) = store()?;
        let digest = BlobDigest::of(b"good");
        let hash = hex::encode(digest.hash);
        for (prefix, key) in [
            ("catalog-pieces", ObjectKey::CatalogPiece(digest)),
            ("catalog-manifests", ObjectKey::CatalogManifest(digest)),
        ] {
            store
                .create_spooled(&key, &Spooled::of(b"good".to_vec()))
                .await?;
            let path = dir.path().join(prefix).join(shard(&hash)).join(&hash);
            assert_eq!(std::fs::read(&path)?, b"good");
            std::fs::write(path, b"evil")?;
            contract::catalog_conflict(&store, &key).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn catalog_objects_do_not_follow_links_to_matching_bytes() -> Result<()> {
        use std::os::unix::fs::symlink;

        let (dir, store) = store()?;
        let sealed = Spooled::of(b"good".to_vec());
        let digest = sealed.digest();
        for (kind, key) in [
            (CatalogObjects::Pieces, ObjectKey::CatalogPiece(digest)),
            (
                CatalogObjects::Manifests,
                ObjectKey::CatalogManifest(digest),
            ),
        ] {
            store.create_spooled(&key, &sealed).await?;
            let (shard, name) = store.place(&key);
            let object = shard.join(name);
            let outside = dir.path().join("elsewhere");
            for path in [&object, &shard, &dir.path().join(kind.directory())] {
                let suffix = object.strip_prefix(path)?;
                let target = if suffix.as_os_str().is_empty() {
                    outside.clone()
                } else {
                    outside.join(suffix)
                };
                std::fs::rename(path, &outside)?;
                symlink(&outside, path)?;
                assert_eq!(store.head(&key).await?, None);
                assert!(store.get_whole(&key, digest.len).await.is_err());
                assert_eq!(store.list_catalog_objects(kind).await?, Vec::new());
                assert!(store.create_spooled(&key, &sealed).await.is_err());
                assert_eq!(std::fs::read_link(path)?, outside);
                assert_eq!(std::fs::read(target)?, b"good");
                std::fs::remove_file(path)?;
                std::fs::rename(&outside, path)?;
            }
            assert_eq!(store.get_whole(&key, digest.len).await?, b"good");
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_regular_files_in_their_pack_shard_are_listed() -> Result<()> {
        let (dir, store) = store()?;
        let (hash, len) = contract::pack(b"good");
        let key = ObjectKey::Pack(hash, len);
        store
            .create_spooled(&key, &Spooled::of(b"good".to_vec()))
            .await?;
        let name = hash.to_hex();
        let shard = shard(&name);
        let packs = dir.path().join("packs");
        let path = packs.join(shard).join(&name);
        assert_eq!(std::fs::read(&path)?, b"good");

        std::fs::write(packs.join(shard).join("stray"), b"stray")?;
        std::fs::write(packs.join(&name), b"unsharded")?;
        let linked_hash = PackHash::from_bytes([0x23; 32]);
        let other_dir = dir.path().join("elsewhere");
        std::fs::create_dir(&other_dir)?;
        std::fs::write(other_dir.join(linked_hash.to_hex()), b"good")?;
        std::os::unix::fs::symlink(&other_dir, packs.join("23"))?;
        let linked_shard = ObjectKey::Pack(linked_hash, len);
        assert_eq!(store.head(&linked_shard).await?, None);
        assert!(store.get(&linked_shard, None).await.is_err());

        let (file_hash, _) = contract::pack(b"link");
        let file_link = ObjectKey::Pack(file_hash, len);
        let (directory, file_name) = store.place(&file_link);
        std::fs::create_dir_all(&directory)?;
        std::os::unix::fs::symlink(&path, directory.join(file_name))?;
        assert_eq!(store.head(&file_link).await?, None);
        assert!(store.get(&file_link, None).await.is_err());
        assert!(
            store
                .create_spooled(&file_link, &Spooled::of(b"link".to_vec()))
                .await
                .is_err()
        );
        assert_eq!(
            store.list_packs().await?,
            vec![(hash, ObjectMeta { size: len })]
        );

        std::fs::write(path, b"evil")?;
        contract::pack_conflicts(&store, b"good", b"evil").await
    }

    #[tokio::test]
    async fn a_pack_listing_ignores_temporary_files_and_non_pack_entries() -> Result<()> {
        let (dir, store) = store()?;
        let key = contract::pack_key(b"pack");
        store
            .create_spooled(&key, &Spooled::of(b"pack".to_vec()))
            .await?;
        let (shard, name) = store.place(&key);
        let good = store.list_packs().await?;
        assert_eq!(good.len(), 1);

        std::fs::write(shard.join(format!(".{name}.123.1.tmp")), b"unfinished")?;
        let packs = dir.path().join(PACK_DIR);
        std::fs::create_dir_all(packs.join("ab"))?;
        for (suffix, fifo) in [(0xdd, false), (0xee, true)] {
            let hash =
                PackHash::from_bytes(std::array::from_fn(
                    |index| {
                        if index == 0 { 0xab } else { suffix }
                    },
                ));
            let key = ObjectKey::Pack(hash, 0);
            let object = store.object_path(&key);
            if fifo {
                assert!(
                    std::process::Command::new("mkfifo")
                        .arg(object)
                        .status()?
                        .success()
                );
            } else {
                std::fs::create_dir(object)?;
            }
            assert_eq!(store.head(&key).await?, None);
        }

        let blocked = PackHash::from_bytes([0xff; 32]);
        std::fs::write(packs.join("ff"), b"not a directory")?;
        assert_eq!(store.head(&ObjectKey::Pack(blocked, 0)).await?, None);

        let non_hex = packs.join("zz");
        std::fs::create_dir(&non_hex)?;
        std::fs::write(non_hex.join(&name), b"misplaced pack")?;
        set_mode(&non_hex, 0)?;
        let listing = store.list_packs().await;
        set_mode(&non_hex, 0o755)?;
        assert_eq!(listing?, good);
        Ok(())
    }

    #[tokio::test]
    async fn prune_disk_pack_inventory_uses_the_same_case_as_head_and_listing() -> Result<()> {
        let (dir, store) = store()?;
        let packs = dir.path().join(PACK_DIR);
        let lower = PackHash::from_bytes([0xab; 32]);
        let mixed = PackHash::from_bytes(std::array::from_fn(
            |index| {
                if index == 0 { 0xab } else { 0x01 }
            },
        ));
        let upper = PackHash::from_bytes([0xcd; 32]);
        std::fs::create_dir_all(packs.join("ab"))?;
        std::fs::create_dir(packs.join("CD"))?;
        std::fs::write(packs.join("ab").join(lower.to_hex()), b"pack")?;
        std::fs::write(
            packs.join("ab").join(lower.to_hex().to_uppercase()),
            b"pack",
        )?;
        std::fs::write(
            packs.join("ab").join(mixed.to_hex().to_uppercase()),
            b"pack",
        )?;
        std::fs::write(
            packs.join("CD").join(upper.to_hex().to_uppercase()),
            b"pack",
        )?;
        let ignores_case = packs.join("AB").is_dir();
        let mut expected = Vec::new();
        for (hash, present) in [(mixed, ignores_case), (lower, true), (upper, ignores_case)] {
            let meta = store.head(&ObjectKey::Pack(hash, 4)).await?;
            assert_eq!(meta.is_some(), present);
            if let Some(meta) = meta {
                expected.push((hash, meta));
            }
        }
        assert_eq!(store.list_packs().await?, expected);
        let inventory = Arc::new(Mutex::new(Vec::new()));
        let output = inventory.clone();
        store
            .inventory(ObjectFamily::Packs, move |entry| {
                locked(&output).push(entry.key);
                Ok(())
            })
            .await?;
        let keys: Vec<_> = expected
            .into_iter()
            .map(|(hash, meta)| ObjectKey::Pack(hash, meta.size))
            .collect();
        assert_eq!(*locked(&inventory), keys);
        Ok(())
    }

    #[tokio::test]
    async fn prune_disk_head_inventory_skips_foreign_and_nonregular_names() -> Result<()> {
        use std::os::unix::fs::symlink;
        let (dir, store) = store()?;
        let valid = test_head(1)?;
        store.create_bytes(&valid, b"head").await?;
        let heads = dir.path().join(HEADS_DIR);
        std::fs::write(heads.join("01"), b"foreign")?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            std::fs::write(heads.join(std::ffi::OsStr::from_bytes(b"\xff")), b"foreign")?;
        }
        std::fs::create_dir(heads.join("2"))?;
        symlink("1", heads.join("3"))?;
        let inventory = Arc::new(Mutex::new(Vec::new()));
        let output = inventory.clone();
        store
            .inventory(ObjectFamily::Heads, move |entry| {
                locked(&output).push(entry.key);
                Ok(())
            })
            .await?;
        assert_eq!(*locked(&inventory), [valid]);

        set_mode(&heads, 0)?;
        let cannot_list = std::fs::read_dir(&heads).is_err();
        let listing = store.inventory(ObjectFamily::Heads, |_| Ok(())).await;
        set_mode(&heads, 0o755)?;
        if cannot_list {
            assert!(listing.is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn prune_disk_pack_inventory_visits_every_page_of_one_shard() -> Result<()> {
        let (dir, store) = store()?;
        let shard = dir.path().join(PACK_DIR).join("ab");
        std::fs::create_dir_all(&shard)?;
        let mut expected = Vec::new();
        for n in (0..1030_u64).rev() {
            let mut bytes = [0xab; 32];
            let (_, suffix) = bytes.split_at_mut(24);
            suffix.copy_from_slice(&n.to_be_bytes());
            let hash = PackHash::from_bytes(bytes);
            std::fs::write(shard.join(hash.to_hex()), b"pack")?;
            expected.push(ObjectKey::Pack(hash, 4));
        }
        expected.reverse();
        let inventory = Arc::new(Mutex::new(Vec::new()));
        let output = inventory.clone();
        store
            .inventory(ObjectFamily::Packs, move |entry| {
                locked(&output).push(entry.key);
                Ok(())
            })
            .await?;
        assert_eq!(*locked(&inventory), expected);
        Ok(())
    }

    #[test]
    fn prune_canary_cleanup_names_the_owner_without_a_catalog() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        const CHILD: &str = "BACKUP_TEST_CANARY_CLEANUP";
        if let Some(dir) = std::env::var_os(CHILD) {
            let root = Path::new(&dir);
            let err = LocalStore::new(root)
                .clean_canary_directories(&[0; 32], CANARY_SHARD)
                .err()
                .context("opened inaccessible packs")?;
            assert!(
                err.to_string().ends_with(&format!(
                    "This belongs to {}. Check access:\n{}",
                    crate::utils::stat::account(0),
                    escaped_path(&root.join(PACK_DIR))
                )),
                "{err:#}"
            );
            return Ok(());
        }
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let packs = tmp.path().join(PACK_DIR);
        std::fs::create_dir(&packs)?;
        std::fs::set_permissions(packs, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))?;
        crate::engine::ownership::tests::run_as(65534, CHILD, tmp.path())
    }

    #[tokio::test]
    async fn prune_disk_canary_preserves_an_existing_shard_and_hides_its_name() -> Result<()> {
        let (_dir, store) = store()?;
        let blob = Spooled::of(vec![7; 16]);
        let digest = blob.digest();
        let key = ObjectKey::PruneCanary(digest);
        let (shard, _) = store.place(&key);
        std::fs::create_dir_all(&shard)?;
        let dirs = store.canary_directories(&digest.hash)?;
        store.create_spooled(&key, &blob).await?;
        assert!(store.head(&key).await?.is_some());
        assert_eq!(store.list_packs().await?, Vec::new());
        store
            .inventory(ObjectFamily::Packs, |_| {
                anyhow::bail!("canary appeared in inventory")
            })
            .await?;
        store.delete_batch(&[key]).await?;
        store.clean_canary_directories(&digest.hash, dirs)?;
        assert!(shard.is_dir());
        assert_eq!(std::fs::read_dir(shard)?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_pack_shard_that_cannot_be_read_fails_the_listing() -> Result<()> {
        let (_dir, store) = store()?;
        let key = contract::pack_key(b"pack");
        store
            .create_spooled(&key, &Spooled::of(b"pack".to_vec()))
            .await?;
        let (closed, _) = store.place(&key);
        set_mode(&closed, 0)?;
        let kept_out = std::fs::read_dir(&closed).is_err();
        let listing = store.list_packs().await;
        let found = store.head(&key).await;
        set_mode(&closed, 0o755)?;
        if kept_out {
            assert!(
                listing.is_err(),
                "a pack shard was omitted from the listing"
            );
            assert!(found.is_err(), "the pack shard could not be searched");
        }
        assert_eq!(store.list_packs().await?.len(), 1);
        assert_eq!(store.head(&key).await?, Some(ObjectMeta { size: 4 }));
        Ok(())
    }

    /// A root that is not there yet is an empty store.
    #[tokio::test]
    async fn a_root_that_does_not_exist_is_an_empty_store() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path().join("not").join("yet"));

        contract::check(&store, false).await
    }

    #[tokio::test]
    async fn confirming_a_returned_pack_never_creates_or_replaces_it() -> Result<()> {
        let (_dir, store) = store()?;
        let bytes = Spooled::of(b"returned".to_vec());
        let key = contract::pack_key(b"returned");
        let path = store.object_path(&key);
        assert!(store.confirm_spooled(&key, &bytes).await.is_err());
        assert!(!path.exists());
        store.create_spooled(&key, &bytes).await?;
        store.confirm_spooled(&key, &bytes).await?;
        std::fs::write(&path, b"unwanted")?;
        assert!(store.confirm_spooled(&key, &bytes).await.is_err());
        assert_eq!(std::fs::read(path)?, b"unwanted");
        Ok(())
    }

    #[tokio::test]
    async fn an_existing_head_is_never_replaced() -> Result<()> {
        let (_dir, store) = store()?;
        let key = test_head(1)?;

        store.create_bytes(&key, b"first head").await?;
        let error = store
            .create_bytes(&key, b"different head")
            .await
            .err()
            .context("head replaced")?;
        assert!(error.is::<AlreadyThere>());
        assert_eq!(store.get(&key, None).await?, b"first head");

        Ok(())
    }

    /// A guard tied to the store is shared with each write and each removal for
    /// as long as it takes, and given back when the object is dealt with.
    #[tokio::test]
    async fn a_held_guard_is_given_back_after_each_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let guard: Arc<dyn Any + Send + Sync> = Arc::new(());
        let store = LocalStore::new(dir.path()).holding(guard.clone());
        let key = test_head(1)?;

        store.create_bytes(&key, b"hello world").await?;
        assert_eq!(store.get(&key, None).await?, b"hello world");
        // The store's share and this one.
        assert_eq!(Arc::strong_count(&guard), 2);

        store.delete(&key).await?;
        assert_eq!(store.head(&key).await?, None);
        assert_eq!(Arc::strong_count(&guard), 2);

        Ok(())
    }

    /// Below a destination's directory nothing is reached through a link: not
    /// the namespace, not a shard or `heads`, not an object. A link there may
    /// lead to another disk, which is not the destination that was admitted.
    #[tokio::test]
    async fn a_link_below_a_destination_leads_nowhere() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir()?;
        let namespace = test_namespace(7);
        let (dest, other) = (dir.path().join("dest"), dir.path().join("other"));
        for disk in [&dest, &other] {
            std::fs::create_dir_all(disk.join(namespace.as_str()))?;
        }
        let root = dest.join(namespace.as_str());
        let elsewhere = other.join(namespace.as_str());
        let store = LocalStore::at(&dest, &namespace).pinned()?;

        // A pack shard is a link to the other disk.
        let sealed = Spooled::of(b"theirs".to_vec());
        let key = contract::pack_key(b"theirs");
        let object = store.object_path(&key);
        let relative = object.strip_prefix(&root)?;
        let target = elsewhere.join(relative);
        let shard = object
            .parent()
            .ok_or_else(|| anyhow!("pack has no shard"))?;
        let target_shard = target
            .parent()
            .ok_or_else(|| anyhow!("pack has no shard"))?;
        std::fs::create_dir(root.join("packs"))?;
        std::fs::create_dir_all(target_shard)?;
        std::fs::write(&target, b"theirs")?;
        symlink(target_shard, shard)?;
        assert_eq!(store.head(&key).await?, None);
        assert!(store.get(&key, None).await.is_err());
        assert_eq!(store.list_packs().await?, Vec::new());
        assert!(store.create_spooled(&key, &sealed).await.is_err());
        assert_eq!(std::fs::read(&target)?, b"theirs");
        std::fs::remove_file(shard)?;

        // An object that is a link: not one, and not taken for the bytes.
        std::fs::write(elsewhere.join("destination"), b"marker")?;
        symlink(elsewhere.join("destination"), root.join("destination"))?;
        assert!(store.head(&ObjectKey::Format1Marker).await?.is_none());
        assert!(store.get(&ObjectKey::Format1Marker, None).await.is_err());
        let Err(err) = store
            .create_spooled(&ObjectKey::Format1Marker, &Spooled::of(b"marker".to_vec()))
            .await
        else {
            return Err(anyhow!("a link was taken for the marker"));
        };
        assert!(
            matches!(
                err.downcast_ref::<AlreadyThere>(),
                Some(AlreadyThere { .. })
            ),
            "{err:#}"
        );

        // `heads` that is a link.
        std::fs::create_dir_all(elsewhere.join("heads"))?;
        std::fs::write(elsewhere.join("heads").join("4"), [4])?;
        symlink(elsewhere.join("heads"), root.join("heads"))?;
        assert!(store.format1_entries("heads", None, 10).await.is_err());

        // A namespace that is a link is not one, pinned or not.
        let linked = dir.path().join("linked");
        std::fs::create_dir(&linked)?;
        symlink(&elsewhere, linked.join(namespace.as_str()))?;
        assert!(LocalStore::at(&linked, &namespace).pinned().is_err());

        Ok(())
    }

    /// A store of a backup at a destination writes under the backup's
    /// namespace, which it makes, and nothing at all when the destination's
    /// directory is not there: that is a disk that is not mounted, and its
    /// mount point is left as it is.
    #[tokio::test]
    async fn a_destination_that_is_not_there_is_not_made() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let namespace = test_namespace(7);
        let missing = dir.path().join("not-mounted");
        let store = LocalStore::at(&missing, &namespace);

        let key = contract::pack_key(b"pack");
        let pack = Spooled::of(b"pack".to_vec());
        for result in [
            store.create_spooled(&key, &pack).await,
            store
                .create_spooled(&ObjectKey::Format1Marker, &Spooled::of(b"marker".to_vec()))
                .await,
        ] {
            let err = result
                .err()
                .ok_or_else(|| anyhow!("written where there is no destination"))?;
            assert!(
                format!("{err:#}").contains("mount the original disk"),
                "{err:#}"
            );
            assert!(crate::storage::not_mounted(&err), "{err:#}");
        }
        assert!(!missing.exists());
        // Nothing can be told of what a disk that is not mounted holds: a
        // look for an object is an error, not an answer that it is absent.
        let looked = [
            store.head(&key).await.map(|_| ()),
            store.format1_entries("heads", None, 10).await.map(|_| ()),
            store.list_packs().await.map(|_| ()),
            store.get(&key, None).await.map(|_| ()),
            store.delete(&key).await,
        ];
        for result in looked {
            let err = result
                .err()
                .ok_or_else(|| anyhow!("an answer about a disk that is not mounted"))?;
            assert!(
                format!("{err:#}").contains("mount the original disk"),
                "{err:#}"
            );
        }

        // A file in the destination's place is not one either.
        std::fs::write(&missing, b"in the way")?;
        assert!(store.create_spooled(&key, &pack).await.is_err());
        std::fs::remove_file(&missing)?;

        // A mount point that is left is an empty directory: the backup's own
        // is not in it, and nothing is made or told there either.
        std::fs::create_dir(&missing)?;
        let err = store
            .create_spooled(&key, &pack)
            .await
            .err()
            .ok_or_else(|| anyhow!("written to a mount point"))?;
        assert!(
            format!("{err:#}").contains("holds no directory of this backup"),
            "{err:#}"
        );
        assert!(crate::storage::not_mounted(&err), "{err:#}");
        assert!(store.head(&key).await.is_err());
        assert_eq!(std::fs::read_dir(&missing)?.count(), 0);

        // Once the disk is there, with the backup's directory, objects are.
        std::fs::create_dir(missing.join(namespace.as_str()))?;
        store.create_spooled(&key, &pack).await?;
        assert!(store.head(&key).await?.is_some());
        assert_eq!(store.list_packs().await?.len(), 1);
        Ok(())
    }

    /// Which of the two ways of being away `err` tells, if it tells one.
    fn away(err: &anyhow::Error) -> Option<&NotMounted> {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<NotMounted>())
    }

    #[test]
    fn a_full_destination_disk_says_to_retry_before_the_write_details() {
        let object = Path::new("/test/line\nbreak");
        let err = std::io::Error::from_raw_os_error(libc::ENOSPC);
        let shown = format!("{:#}", destination_write_error("write", object, err));
        assert!(
            shown.starts_with("the destination disk or quota is out of space:")
                && shown
                    .split_once(". Cannot write")
                    .is_some_and(|(advice, _)| {
                        advice.contains("without removing backup data")
                            && advice.contains("rerun the command")
                    }),
            "{shown}"
        );
        assert!(shown.contains(r"/test/line\x0Abreak"), "{shown}");
        assert!(shown.contains("os error 28"), "{shown}");

        let err = std::io::Error::from_raw_os_error(libc::EIO);
        let shown = format!("{:#}", destination_write_error("write", object, err));
        assert!(shown.starts_with("cannot write"), "{shown}");
        assert!(!shown.contains("out of space"), "{shown}");
    }

    #[test]
    fn a_disk_that_is_away_says_to_mount_it_without_removing_the_destination() {
        let destination = PathBuf::from("/mnt/line\nbreak");
        let namespace = "backup-directory";
        let advice =
            "Check its path; if it is on a disk, mount the original disk. Then rerun the command";
        for error in [
            NotMounted::Missing {
                destination: destination.clone(),
            },
            NotMounted::EmptyMountPoint {
                destination,
                namespace: namespace.to_string(),
            },
        ] {
            let shown = error.to_string();
            assert!(shown.contains(r"/mnt/line\x0Abreak"), "{shown}");
            assert!(
                shown
                    .split_once(advice)
                    .is_some_and(|(first, _)| !first.contains(namespace)),
                "{shown}"
            );
            assert!(!shown.contains("--rm-to"), "{shown}");
        }
    }

    /// A destination is away (what admission opens, [`LocalStore::pinned`])
    /// in two cases only: nothing at its path, or its directory with nothing
    /// mounted on it and no entry of the namespace. A file or a link that
    /// leads nowhere at the destination, a file or a link at the namespace,
    /// a path through a file, and a volume mounted there without the
    /// namespace are refused otherwise, with what is in the way.
    #[test]
    fn only_nothing_there_or_an_empty_mount_point_is_away() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let namespace = test_namespace(7);
        let dest = dir.path().join("disk");
        let refused = |dest: &Path, mounted: MountedOn| -> Result<anyhow::Error> {
            LocalStore::at(dest, &namespace)
                .with_mounted_on(mounted)
                .pinned()
                .err()
                .context("a store was pinned")
        };
        let nothing_mounted: MountedOn = |_, _| Ok(false);
        let something_mounted: MountedOn = |_, _| Ok(true);
        let cannot_tell: MountedOn = |_, _| Err(Errno::IO);

        let err = refused(&dest, nothing_mounted)?;
        assert_eq!(
            away(&err),
            Some(&NotMounted::Missing {
                destination: dest.clone()
            })
        );
        let err = refused(&dest.join("below"), nothing_mounted)?;
        assert!(
            matches!(away(&err), Some(NotMounted::Missing { .. })),
            "{err:#}"
        );

        std::fs::write(&dest, b"in the way")?;
        let err = refused(&dest, nothing_mounted)?;
        assert_eq!(away(&err), None, "{err:#}");
        assert!(format!("{err:#}").contains("is not a directory"), "{err:#}");
        let err = refused(&dest.join("below"), nothing_mounted)?;
        assert_eq!(away(&err), None, "{err:#}");
        std::fs::remove_file(&dest)?;

        std::os::unix::fs::symlink(dir.path().join("nowhere"), &dest)?;
        let err = refused(&dest, nothing_mounted)?;
        assert_eq!(away(&err), None, "{err:#}");
        assert!(
            format!("{err:#}").contains("a link that leads to nothing"),
            "{err:#}"
        );
        std::fs::remove_file(&dest)?;

        std::fs::create_dir(&dest)?;
        let err = refused(&dest, nothing_mounted)?;
        assert_eq!(
            away(&err),
            Some(&NotMounted::EmptyMountPoint {
                destination: dest.clone(),
                namespace: namespace.as_str().to_owned()
            })
        );
        let err = refused(&dest, something_mounted)?;
        assert_eq!(away(&err), None, "{err:#}");
        assert!(
            format!("{err:#}").contains(&format!(
                "a volume is mounted at {} but holds no directory of this backup",
                dest.display()
            )),
            "{err:#}"
        );
        // Both are a directory without the namespace, which a recovery tells
        // as nothing of its phrase being there.
        assert!(err.chain().any(<dyn std::error::Error>::is::<NoNamespace>));
        let err = refused(&dest, cannot_tell)?;
        assert_eq!(away(&err), None, "{err:#}");
        assert!(err.chain().any(<dyn std::error::Error>::is::<NoNamespace>));
        assert!(
            format!("{err:#}").contains("whether a volume is mounted there cannot be told"),
            "{err:#}"
        );

        let at_namespace = dest.join(namespace.as_str());
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere)?;
        for (what, put) in [
            (
                "a file",
                Box::new(|| std::fs::write(&at_namespace, b"x")) as Box<dyn Fn() -> _>,
            ),
            (
                "a link to a directory",
                Box::new(|| std::os::unix::fs::symlink(&elsewhere, &at_namespace)),
            ),
            (
                "a link that leads nowhere",
                Box::new(|| std::os::unix::fs::symlink(dir.path().join("none"), &at_namespace)),
            ),
        ] {
            put()?;
            let err = refused(&dest, nothing_mounted)?;
            assert_eq!(away(&err), None, "{what}: {err:#}");
            assert!(
                format!("{err:#}").contains("a link or a file is in its place"),
                "{what}: {err:#}"
            );
            std::fs::remove_file(&at_namespace)?;
        }

        // With the namespace there, the store is pinned, whatever is mounted.
        std::fs::create_dir(&at_namespace)?;
        LocalStore::at(&dest, &namespace)
            .with_mounted_on(something_mounted)
            .pinned()?;
        Ok(())
    }

    /// A link at the destination's path that leads to a directory without
    /// the namespace is never away, also with nothing mounted where it leads
    /// and spelled with a trailing slash: it is refused with words that say
    /// a link is there. One that leads to the directory with the namespace
    /// is the destination.
    #[test]
    fn a_link_at_the_destination_is_never_away() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let namespace = test_namespace(7);
        let (dest, blank) = (dir.path().join("disk"), dir.path().join("blank"));
        std::fs::create_dir(&blank)?;
        std::os::unix::fs::symlink(&blank, &dest)?;
        let nothing_mounted: MountedOn = |_, _| Ok(false);
        let mut slashed = dest.clone().into_os_string();
        slashed.push("/");
        for at in [dest.clone(), PathBuf::from(slashed)] {
            let err = LocalStore::at(&at, &namespace)
                .with_mounted_on(nothing_mounted)
                .pinned()
                .err()
                .context("a store was pinned")?;
            assert_eq!(away(&err), None, "{err:#}");
            assert!(!crate::storage::not_mounted(&err), "{err:#}");
            assert!(format!("{err:#}").contains("is a link"), "{err:#}");
        }

        std::fs::create_dir(blank.join(namespace.as_str()))?;
        LocalStore::at(&dest, &namespace)
            .with_mounted_on(nothing_mounted)
            .pinned()?;
        Ok(())
    }

    /// The root directory is the root of a mount wherever the system tells:
    /// a destination there without the namespace is refused as a volume
    /// mounted without this backup, never taken for an empty mount point.
    #[test]
    fn a_mounted_volume_without_the_namespace_is_not_away() -> Result<()> {
        let namespace = test_namespace(7);
        let root = open_directory_at(rustix::fs::CWD, "/")?;
        if crate::utils::stat::is_mount_root(&root, Path::new("/")).is_none() {
            // A system that does not tell; the device of `/` is that of `..`.
            return Ok(());
        }
        assert!(crate::utils::stat::mounted_on(&root, Path::new("/"))?);
        let err = LocalStore::at("/", &namespace)
            .pinned()
            .err()
            .context("the root holds a namespace")?;
        assert_eq!(away(&err), None, "{err:#}");
        assert!(
            format!("{err:#}").contains("a volume is mounted at / but holds no directory"),
            "{err:#}"
        );
        // A directory below it on the same volume is no mount root.
        let dir = tempfile::tempdir()?;
        let held = open_directory_at(rustix::fs::CWD, dir.path())?;
        assert!(!crate::utils::stat::mounted_on(&held, dir.path())?);
        Ok(())
    }

    /// The temporary files of objects that are created are in a directory of
    /// their own, so that one left by a writer that was stopped is not taken
    /// for a numbered object; and none is left by one that went through.
    #[tokio::test]
    async fn created_objects_leave_their_numbers_alone() -> Result<()> {
        let (dir, store) = store()?;
        store
            .create_spooled(&test_head(4)?, &Spooled::of(vec![4]))
            .await?;
        let tmp = dir.path().join(".tmp");
        assert_eq!(std::fs::read_dir(&tmp)?.count(), 0);

        // What a stopped writer left.
        std::fs::write(tmp.join(".5.123.0.tmp"), b"half a head")?;
        let directory = test_head_name(4)?.directory.to_string();
        let entries = store.format1_entries(&directory, None, 10).await?;
        let [entry] = entries.as_slice() else {
            bail!("unexpected head entries");
        };
        assert_eq!(entry.path, test_head_name(4)?.to_string());

        // A foreign entry is reported with its real name, not as a generation.
        for stray in ["5.tmp", "05", "x"] {
            let path = dir.path().join(&directory).join(stray);
            std::fs::write(&path, b"stray")?;
            assert!(
                store
                    .format1_entries(&directory, None, 10)
                    .await?
                    .iter()
                    .any(|e| e.path == format!("{directory}/{stray}"))
            );
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// A sweep of the staging place removes the temporary files that were
    /// not written to for longer than it is told, and nothing else: not a
    /// file written to since, not one of another name, not a directory or a
    /// link, not what a link leads to.
    #[tokio::test]
    async fn a_sweep_removes_only_what_stopped_writes_left() -> Result<()> {
        let (dir, store) = store()?;
        assert_eq!(store.sweep_exclusive(Duration::from_hours(1)).await?, 0);
        store
            .create_spooled(&test_head(1)?, &Spooled::of(vec![1]))
            .await?;
        let tmp = dir.path().join(".tmp");
        let outside = dir.path().join("outside.tmp");
        std::fs::write(&outside, b"not in staging")?;
        let aged = |name: &str| -> Result<std::path::PathBuf> {
            let path = tmp.join(name);
            let file = std::fs::File::create(&path)?;
            file.set_modified(std::time::SystemTime::now() - Duration::from_hours(2))?;
            Ok(path)
        };
        let left = aged(".1.123.0.tmp")?;
        let other = aged("other")?;
        // Named like no temporary file: no object, no number, or another
        // name altogether.
        let strays = [
            aged(".notes.tmp")?,
            aged("..1.2.tmp")?,
            aged(".1.x.0.tmp")?,
            aged(".1.123.tmp")?,
        ];
        let pack = aged(&format!(".{}.123.7.tmp", "ab".repeat(32)))?;
        let fresh = tmp.join(".1.123.1.tmp");
        std::fs::write(&fresh, b"still written")?;
        std::fs::create_dir(tmp.join(".dir.1.2.tmp"))?;
        std::os::unix::fs::symlink(&outside, tmp.join(".link.1.2.tmp"))?;

        assert_eq!(store.sweep_exclusive(Duration::from_hours(1)).await?, 2);
        assert!(!left.exists() && !pack.exists());
        for kept in strays
            .iter()
            .chain([&other, &fresh, &tmp.join(".dir.1.2.tmp"), &outside])
        {
            assert!(kept.exists(), "{}", kept.display());
        }
        assert!(tmp.join(".link.1.2.tmp").symlink_metadata().is_ok());
        Ok(())
    }

    /// A created object that is found with its bytes is taken only once it is
    /// on disk: a directory in its place, or a file of another kind, is not it.
    #[tokio::test]
    async fn what_is_not_a_file_is_not_a_created_object() -> Result<()> {
        let (dir, store) = store()?;
        let path = dir.path().join(test_head_name(1)?.to_string());
        std::fs::create_dir_all(&path)?;
        let err = store
            .create_spooled(&test_head(1)?, &Spooled::of(vec![1]))
            .await
            .err()
            .ok_or_else(|| anyhow!("a directory was taken for the head"))?;
        assert!(err.downcast_ref::<AlreadyThere>().is_some(), "{err:#}");
        assert!(path.is_dir());
        Ok(())
    }

    /// Each kind of object has its place under the root.
    #[tokio::test]
    async fn each_object_has_its_place() -> Result<()> {
        let (dir, store) = store()?;
        let (hash, len) = contract::pack(b"x");
        let pack = ObjectKey::Pack(hash, len);
        let name = hash.to_hex();
        let shard = name.get(..2).ok_or_else(|| anyhow!("pack has no shard"))?;
        let shard = dir.path().join("packs").join(shard);

        store
            .create_spooled(&pack, &Spooled::of(b"x".to_vec()))
            .await?;
        let manifest = Spooled::of(b"manifest".to_vec());
        let digest = hex::encode(manifest.digest().hash);
        let catalog_shard = dir
            .path()
            .join("catalog-manifests")
            .join(digest.get(..2).ok_or_else(|| anyhow!("missing shard"))?);
        store
            .create_spooled(&ObjectKey::CatalogManifest(manifest.digest()), &manifest)
            .await?;
        store.create_bytes(&test_head(1)?, b"head").await?;

        store
            .create_bytes(&ObjectKey::Format1Marker, b"marker")
            .await?;

        for expected in [
            shard.join(name),
            catalog_shard.join(&digest),
            dir.path().join(test_head_name(1)?.to_string()),
            dir.path().join("destination"),
        ] {
            assert!(expected.is_file(), "expected an object at {expected:?}");
        }
        // Nothing is left of the temp files they were written to.
        for directory in [
            dir.path().to_path_buf(),
            shard,
            catalog_shard,
            dir.path().join("heads"),
        ] {
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                assert!(
                    !is_temporary_name(entry.file_name().as_encoded_bytes()),
                    "{entry:?}"
                );
            }
        }

        assert_eq!(std::fs::read_dir(dir.path().join(TMP_DIR))?.count(), 0);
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
                let key = test_head(1)?;
                store.create_bytes(&key, &[7; 4096]).await?;
                let path = dir.path().join(test_head_name(1)?.to_string());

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

    #[tokio::test]
    async fn dropping_a_local_read_stops_filling_its_spool() -> Result<()> {
        use crate::storage::spool::{Scratch, Spool};
        use std::{sync::mpsc, time::Duration};
        use tokio::sync::oneshot;

        struct PausedSpool {
            spool: Option<Spool>,
            paused: Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>,
            finished: Option<oneshot::Sender<u64>>,
        }

        impl Write for PausedSpool {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let spool = self
                    .spool
                    .as_mut()
                    .ok_or_else(|| io::Error::other("no spool"))?;
                let written = spool.write(bytes)?;
                if let Some((started, resume)) = self.paused.take() {
                    let _ = started.send(());
                    resume.recv().map_err(io::Error::other)?;
                }
                Ok(written)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Drop for PausedSpool {
            fn drop(&mut self) {
                if let (Some(spool), Some(finished)) = (self.spool.take(), self.finished.take()) {
                    let _ = finished.send(spool.finish().digest().len);
                }
            }
        }

        let (dir, store) = store()?;
        let key = test_head(1)?;
        let bytes = vec![7; READ_LEN * 3];
        let len = u64::try_from(bytes.len())?;
        store.create_bytes(&key, &bytes).await?;
        let deadline = Duration::from_secs(5);
        for whole in [true, false] {
            let (started, wait) = oneshot::channel();
            let (resume, paused) = mpsc::channel();
            let (finished, done) = oneshot::channel();
            let sink = PausedSpool {
                spool: Some(Scratch::new(dir.path()).keeping_in_memory(0).spool()),
                paused: Some((started, paused)),
                finished: Some(finished),
            };
            let (store, key) = (store.clone(), key.clone());
            let read = tokio::spawn(async move {
                if whole {
                    store.get_whole_into(&key, len, sink).await
                } else {
                    store.get_range_into(&key, 0..len, sink).await
                }
            });
            tokio::time::timeout(deadline, wait).await??;
            read.abort();
            assert!(read.await.is_err_and(|err| err.is_cancelled()));
            resume.send(())?;
            assert_eq!(
                tokio::time::timeout(deadline, done).await??,
                READ_LEN as u64
            );
        }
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
            read_whole(
                &std::fs::File::open(&path)?,
                Some(len),
                Vec::new(),
                &AtomicBool::new(false),
            )
            .err()
            .and_then(|error| error.downcast_ref::<OtherLength>().copied())
            .ok_or_else(|| anyhow!("{len} bytes were read as the object"))
        };

        std::fs::write(&path, [7; 4096])?;
        assert_eq!(
            read_whole(
                &std::fs::File::open(&path)?,
                Some(4096),
                Vec::new(),
                &AtomicBool::new(false)
            )?
            .0,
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
        let error = read_whole(
            &std::fs::File::open(&path)?,
            Some(wanted),
            UpTo(wanted),
            &AtomicBool::new(false),
        )
        .err();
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
            read_whole(
                &std::fs::File::open(&path)?,
                Some(0),
                Vec::new(),
                &AtomicBool::new(false)
            )?
            .0,
            Vec::<u8>::new()
        );

        Ok(())
    }

    struct ChangeOnWrite<F>(Option<F>);

    impl<F: FnOnce() -> io::Result<()>> Write for ChangeOnWrite<F> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(change) = self.0.take() {
                change()?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn evidence_is_undecided_when_the_open_file_or_its_name_changes() -> Result<()> {
        let (_dir, store) = store()?;
        let bytes = vec![7; READ_LEN * 3];
        let digest = crate::utils::hash::BlobDigest::of(&bytes);
        let key = ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len);
        let path = store.object_path(&key);
        std::fs::create_dir_all(parent_of(&path))?;
        for change in ["shrink", "rewrite", "replace", "link"] {
            std::fs::write(&path, &bytes)?;
            std::fs::File::open(&path)?.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
            let path = path.clone();
            let sink = ChangeOnWrite(Some(move || match change {
                "shrink" => std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)?
                    .set_len(1),
                "rewrite" => {
                    use std::os::unix::fs::FileExt;
                    let file = std::fs::OpenOptions::new().write(true).open(&path)?;
                    file.write_all_at(b"new", 0)?;
                    file.write_all_at(b"now", READ_LEN as u64)
                }
                "replace" => {
                    let replacement = path.with_extension("new");
                    std::fs::copy(&path, &replacement)?;
                    std::fs::rename(replacement, &path)
                }
                _ => {
                    let old = path.with_extension("old");
                    std::fs::rename(&path, &old)?;
                    std::os::unix::fs::symlink(old, &path)
                }
            }));
            let result = store.get_complete_into(&key, sink).await;
            assert!(result.is_err_and(|err| err.is::<Undecided>()), "{change}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn evidence_is_undecided_when_the_shard_is_replaced_during_the_read() -> Result<()> {
        let (_dir, store) = store()?;
        let bytes = vec![7; READ_LEN * 3];
        let digest = crate::utils::hash::BlobDigest::of(&bytes);
        let key = ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len);
        let path = store.object_path(&key);
        std::fs::create_dir_all(parent_of(&path))?;
        std::fs::write(&path, &bytes)?;
        let sink = ChangeOnWrite(Some(move || {
            let shard = parent_of(&path);
            std::fs::rename(shard, shard.with_extension("old"))?;
            std::fs::create_dir(shard)?;
            std::fs::write(path, b"replacement")
        }));

        let result = store.get_complete_into(&key, sink).await;
        assert!(result.is_err_and(|err| err.is::<Undecided>()));
        Ok(())
    }

    #[tokio::test]
    async fn an_overlong_local_object_spools_only_its_recorded_length() -> Result<()> {
        use crate::storage::{PackEvidence, read_pack_evidence, spool::Scratch};

        let (dir, store) = store()?;
        let bytes = b"recorded pack";
        let digest = crate::utils::hash::BlobDigest::of(bytes);
        let hash = PackHash::from_bytes(digest.hash);
        let path = store.object_path(&ObjectKey::Pack(hash, digest.len));
        std::fs::create_dir_all(parent_of(&path))?;
        std::fs::write(&path, bytes)?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(digest.len + (256 << 20))?;

        let scratch = Scratch::new(dir.path()).keeping_in_memory(0);
        let PackEvidence::Damaged(spool) =
            read_pack_evidence(&store, hash, digest.len, &scratch).await?
        else {
            bail!("a matching prefix does not make a longer object intact");
        };
        assert_eq!(spool.digest(), digest);
        Ok(())
    }

    /// A temporary name that something has is passed over: what has it is
    /// neither written to nor removed.
    #[tokio::test]
    async fn a_temporary_name_that_is_taken_is_left_alone() -> Result<()> {
        let (dir, store) = store()?;
        let directory = dir.path().join(TMP_DIR);
        std::fs::create_dir_all(&directory)?;
        let next = TMP_SEQ.load(Ordering::Relaxed);
        let taken: Vec<PathBuf> = (next..next + 8)
            .map(|seq| directory.join(format!(".{:020}.{}.{seq}.tmp", 1, std::process::id())))
            .collect();
        for path in &taken {
            std::fs::write(path, b"someone else's")?;
        }

        store.create_bytes(&test_head(1)?, b"the object").await?;

        assert_eq!(
            std::fs::read(store.object_path(&test_head(1)?))?,
            b"the object"
        );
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
                    let key = test_head(1)?;
                    store.create_bytes(&key, &[7; 4096]).await?;
                    let path = dir.path().join(test_head_name(1)?.to_string());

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
            let key = test_head(1)?;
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
        let key = test_head(1)?;
        store.create_bytes(&key, b"").await?;
        std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join(test_head_name(1)?.to_string()))?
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
        let shard = dir.path().join(test_head_name(1)?.directory.to_string());
        std::fs::create_dir_all(&shard)?;

        std::fs::write(dir.path().join("elsewhere"), b"payload")?;
        std::os::unix::fs::symlink(
            dir.path().join("elsewhere"),
            shard.join("00000000000000000001"),
        )?;
        std::os::unix::fs::symlink(shard.join("nowhere"), shard.join("00000000000000000002"))?;
        assert!(
            Command::new("mkfifo")
                .arg(shard.join("00000000000000000003"))
                .status()?
                .success()
        );
        for id in [
            "00000000000000000001",
            "00000000000000000002",
            "00000000000000000003",
        ] {
            store.delete(&test_head(id.parse()?)?).await?;
            assert!(shard.join(id).symlink_metadata().is_err(), "{id}");
        }
        // The link went, not the file it led to.
        assert_eq!(std::fs::read(dir.path().join("elsewhere"))?, b"payload");

        let directory = shard.join("00000000000000000004");
        std::fs::create_dir(&directory)?;
        std::fs::write(directory.join("kept"), b"kept")?;
        assert!(store.delete(&test_head(4)?).await.is_err());
        assert_eq!(std::fs::read(directory.join("kept"))?, b"kept");
        assert_eq!(store.head(&test_head(4)?).await?, None);

        Ok(())
    }

    /// What is not a regular file is not an object, and is not read: a pipe
    /// would hold the reader, and a device gives bytes that were never stored.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_regular_file_is_an_object() -> Result<()> {
        use std::{os::unix::fs::OpenOptionsExt, process::Command, time::Duration};

        let (dir, store) = store()?;
        let shard = dir.path().join(test_head_name(1)?.directory.to_string());
        std::fs::create_dir_all(&shard)?;

        let directory = "00000000000000000001";
        std::fs::create_dir(shard.join(directory))?;
        let pipe = "00000000000000000002";
        assert!(
            Command::new("mkfifo")
                .arg(shard.join(pipe))
                .status()?
                .success()
        );
        let device = "00000000000000000003";
        std::os::unix::fs::symlink("/dev/null", shard.join(device))?;
        let linked = "00000000000000000004";
        std::fs::write(dir.path().join("elsewhere"), b"payload")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), shard.join(linked))?;

        for id in [directory, pipe, device, linked] {
            let key = test_head(id.parse()?)?;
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
        // A link to a regular file is not one either: it may lead to another
        // disk.

        // Where a file is in the place of a shard directory, there is no object
        // (and none can be put there, and there is none to remove).
        std::fs::rename(&shard, dir.path().join("previous-heads"))?;
        std::fs::write(&shard, b"not a directory")?;
        let below = test_head(5)?;
        assert_eq!(store.head(&below).await?, None);
        assert!(store.get(&below, None).await.is_err());
        assert!(store.create_bytes(&below, b"x").await.is_err());
        store.delete(&below).await?;

        Ok(())
    }
}
