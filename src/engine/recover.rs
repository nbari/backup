//! Recover a backup from one of its destinations, when its catalog is lost
//! with the host (DESIGN §8).
//!
//! A recovery takes the name of the backup and a destination, and asks for
//! the recovery phrase: nothing else is needed. At the destination it reads,
//! under the namespace that the phrase gives, the marker, then the head of
//! the latest publication (or of the generation it is told), and checks both
//! with the catalog key before it uses anything in them. The head names
//! a sealed manifest of pieces checked and opened into a private file
//! before SQLite sees the image.
//!
//! The catalog is opened in a staging directory of its own (the one `new`
//! uses), checked (a backup catalog of this format, with the phrase's public
//! key and the latest version the head names), and adopted
//! ([`SqliteCatalog::adopt_recovered`]): the destination it came from is
//! where it is now, its head is its floor, and it has no credit, so that the
//! next run or repair publishes there again before a version is sealed there.
//! Then it is put in place as the catalog of the backup, and the key cache is
//! written, as `new` does. A stopped recovery removes its staging directory.
//!
//! The destination is a disk at the path it is mounted at now, or an S3
//! destination by its target (its canonical spelling is where it is on
//! record). Every other S3 destination on record is looked at before the
//! catalog is adopted: one whose marker is the recovered destination's is
//! that destination under another name, and is detached.
//!
//! A recovery works under the backup's lock, and only where nothing of a
//! backup of that name is. It writes nothing at the destination.

use crate::{
    db::sqlite::{
        Destination, Rebound, RecoveredFrom, SqliteCatalog, migrate, recovery_public_key,
    },
    engine::{
        catalog_pages::{
            head::{HEAD_LEN, Head},
            recovery::assemble,
        },
        create::{Staging, check_name, directory_of, ensure_names_free, put_in_place},
        lock::CatalogLock,
        published::{MARKER_LEN, read_marker},
        scratch::ScratchDirectory,
        wkey,
    },
    storage::{
        BlobStore, DestinationKind, Generation, Namespace, ObjectKey, Store, spool::Scratch,
    },
    utils::{
        crypto::{BackupKeys, backup_keys},
        format::escaped_path,
    },
};
use anyhow::{Context as _, Result, anyhow};
use bip39::{Language, Mnemonic};
use std::{
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// A recovery that may go ahead: the name is free, and held.
pub struct Recovery {
    config_dir: PathBuf,
    name: String,
    _lock: CatalogLock,
}

/// What a recovery did.
#[derive(Debug)]
pub struct Recovered {
    /// Where the catalog of the backup is now.
    pub db_path: PathBuf,
    /// The generation of the publication it was recovered from.
    pub generation: u64,
    /// The latest version it holds.
    pub version: u64,
    /// The generation of the newest head at the destination recovered from,
    /// when an older publication was asked for and that head is one of the
    /// destination's.
    pub newer: Option<u64>,
    /// Where the destination recovered from is on record now (its label):
    /// where it was when that is the directory it was recovered from,
    /// however that was spelled.
    pub at: String,
    /// What it changed of the destinations on record.
    pub rebound: Rebound,
    /// The other S3 destinations on record that could not be looked at, to
    /// tell whether they are the one recovered from (by their labels): they
    /// stay as they are.
    pub unread: Vec<String>,
    /// The destinations on record, as they are now.
    pub destinations: Vec<Destination>,
}

impl Recovery {
    /// Begin to recover the backup `name` in `config_dir`: under its lock,
    /// where nothing of a backup of that name is. What a `new` or a `recover`
    /// of the name that stopped left in its staging directory goes.
    ///
    /// # Errors
    /// Returns an error if the name is not one a backup can have, the backup
    /// is locked ([`crate::engine::lock::CatalogBusy`]), or anything of a
    /// backup of that name is there.
    pub fn begin(config_dir: &Path, name: &str) -> Result<Self> {
        check_name(name).map_err(|err| anyhow!("{err}"))?;
        // Where it really is, once: a link on the way to it that leads
        // elsewhere later does not take the recovery with it.
        let config_dir = std::fs::canonicalize(config_dir).map_err(|err| {
            anyhow!(
                "Cannot open the configuration directory {}: {err}",
                escaped_path(config_dir)
            )
        })?;
        let lock = CatalogLock::try_acquire(&config_dir, name)?;
        Staging::remove_left(&config_dir, name)?;
        ensure_names_free(
            &config_dir.join(format!("{name}.db")),
            &wkey::wkey_path(&config_dir, name),
            name,
        )?;
        Ok(Self {
            config_dir,
            name: name.to_string(),
            _lock: lock,
        })
    }

    /// Recover the backup from the destination `from`, by the head of
    /// `generation` there or, without one, by the latest; `phrase` gives the
    /// recovery phrase.
    ///
    /// # Errors
    /// Returns an error if the phrase cannot be had or is not one, `from` is
    /// not a destination of the backup of that phrase, what is there is not
    /// what a publication of it put there, a catalog of the backup is in the
    /// configuration directory already, or the catalog cannot be put in
    /// place. Nothing is put in place then, unless the error says it is (the
    /// key cache could not be written after it, which the phrase gives
    /// again).
    pub async fn recover(
        self,
        from: &str,
        generation: Option<u64>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
    ) -> Result<Recovered> {
        let (kind, from) = place_of(from)?;
        let from = from.as_str();
        let phrase = phrase()?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
            .map_err(|_| anyhow!("Invalid recovery mnemonic"))?;
        let keys = backup_keys(&mnemonic)?;
        // Held until the catalog is in place: no other recovery here looks
        // for the catalogs of the backup, under any name, meanwhile.
        let _recovering = lock_directory(&self.config_dir)?;
        if let Some(other) = catalog_of(&self.config_dir, &keys)? {
            return Err(anyhow!(
                "The backup \"{other}\" in this configuration directory is this backup: it \
                 would have two catalogs, each writing at its destinations. Remove that one \
                 (`{other}.db` and `{other}.wkey`) to recover it as \"{}\"",
                self.name
            ));
        }

        let mut found = Found::at(kind, from, generation, &keys).await?;
        let (staging, staged) = loop {
            let staging = RecoveryStaging(Staging::make(&self.config_dir, &self.name)?);
            let staged = async {
                let on_record = found
                    .open_into(&staging, &keys, &self.config_dir)
                    .await
                    .with_context(|| format!("cannot recover the catalog at {from}"))?;
                let probed = found.probe(&on_record, &keys).await;
                let staged = found.adopt(&staging, from, &on_record, &probed)?;
                found.unchanged(&staged, &keys, &on_record, &probed).await?;
                Ok::<_, anyhow::Error>(staged)
            }
            .await;
            match staged {
                Ok(staged) => {
                    let checked = found.final_check(&keys, generation.is_some()).await;
                    match checked {
                        Ok(true) => {
                            staging.remove()?;
                        }
                        Ok(false) => break (staging, staged),
                        Err(err) => {
                            return match staging.remove() {
                                Ok(()) => Err(err),
                                Err(left) => {
                                    Err(err
                                        .context(format!("and staging was not removed: {left:#}")))
                                }
                            };
                        }
                    }
                }
                Err(err) => {
                    if let Err(left) = staging.remove() {
                        return Err(err.context(format!("and staging was not removed: {left:#}")));
                    }
                    if generation.is_some() {
                        return Err(err);
                    }
                    match found.advance(&keys).await {
                        Ok(true) => {}
                        Ok(false) => return Err(err),
                        Err(advance) => {
                            return Err(err
                                .context(format!("and the final head check failed: {advance:#}")));
                        }
                    }
                }
            }
        };
        let db_path = self.config_dir.join(format!("{}.db", self.name));
        put_in_place(&staging, &db_path, &keys)?;
        Ok(Recovered {
            db_path,
            generation: found.head.generation.get(),
            version: found.head.version,
            newer: found.newer,
            at: staged.shown,
            rebound: staged.rebound,
            unread: staged.unread,
            destinations: staged.destinations,
        })
    }
}

// Own the staged catalog across awaits, including cancellation of recovery.
struct RecoveryStaging(Staging);

impl std::ops::Deref for RecoveryStaging {
    type Target = Staging;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for RecoveryStaging {
    fn drop(&mut self) {
        if let Err(err) = self.0.remove() {
            tracing::warn!(error = %err, "cannot remove staged recovery catalog");
        }
    }
}

/// The kind and the spelling of the destination a recovery is from: a disk
/// by its absolute path, an S3 destination by its canonical target. A value
/// that may name S3 and is not a target is refused without being shown (it
/// may carry keys).
///
/// # Errors
/// Returns an error if `from` is neither.
fn place_of(from: &str) -> Result<(DestinationKind, String)> {
    match DestinationKind::of_target(from) {
        DestinationKind::S3 => crate::storage::s3::target::S3Target::parse(from)
            .map(|target| (DestinationKind::S3, target.to_string()))
            .map_err(|err| {
                anyhow!(
                    "The destination is not a valid S3 target: {err} (it is not shown: it may \
                     carry keys)"
                )
            }),
        DestinationKind::Filesystem if DestinationKind::may_name_s3(from.as_bytes()) => {
            Err(anyhow!(
                "The destination is not a valid S3 target, and a path cannot look like one (it \
                 is not shown: it may carry keys)"
            ))
        }
        DestinationKind::Filesystem if !Path::new(from).is_absolute() => {
            Err(anyhow!("Destination path must be absolute: {from}"))
        }
        DestinationKind::Filesystem => Ok((DestinationKind::Filesystem, from.to_string())),
        DestinationKind::Detached => Err(anyhow!(
            "A backup can be recovered only from a path or an S3 target, not {from}"
        )),
    }
}

/// What the marker at an S3 target on record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probed {
    /// The marker of the destination recovered from: the same place.
    Same,
    /// Another marker, or none.
    Other,
    /// It could not be looked at.
    Unread,
}

/// What the marker at the S3 destination `target` of the backup that `keys`
/// are of says of the identity `ident`.
async fn probe(target: &str, namespace: &Namespace, keys: &BackupKeys, ident: [u8; 16]) -> Probed {
    let Ok(Some(store)) = Store::open(DestinationKind::S3, target, namespace) else {
        return Probed::Unread;
    };
    match store.head(&ObjectKey::Marker).await {
        Ok(None) => return Probed::Other,
        Ok(Some(_)) => {}
        Err(_) => return Probed::Unread,
    }
    let Ok(len) = u64::try_from(MARKER_LEN) else {
        return Probed::Unread;
    };
    match store.get_whole(&ObjectKey::Marker, len).await {
        Ok(marker) => match read_marker(&keys.catalog_key, &marker) {
            Ok(found) if found == ident => Probed::Same,
            Ok(_) => Probed::Other,
            Err(_) => Probed::Unread,
        },
        Err(_) => Probed::Unread,
    }
}

/// Lock `config_dir` for a recovery: the lock holds as long as the file that
/// is given does. Only recoveries take it.
///
/// # Errors
/// Returns an error if another recovery holds it, or it cannot be taken.
fn lock_directory(config_dir: &Path) -> Result<std::fs::File> {
    let directory = std::fs::File::open(config_dir)?;
    match directory.try_lock() {
        Ok(()) => Ok(directory),
        Err(std::fs::TryLockError::WouldBlock) => Err(anyhow!(
            "Another recovery is at work in this configuration directory; nothing was changed. \
             Try again when it has finished"
        )),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(anyhow!("Cannot lock {}: {err}", escaped_path(config_dir)))
        }
    }
}

/// The name of a backup in `config_dir` whose catalog has the public key of
/// `keys`, if one has it.
///
/// # Errors
/// Returns an error if the directory cannot be read, or a catalog in it cannot
/// be opened: whether it is of the backup cannot be told then.
fn catalog_of(config_dir: &Path, keys: &BackupKeys) -> Result<Option<String>> {
    for entry in std::fs::read_dir(config_dir)? {
        let entry = entry?;
        if super::reserved_work_name(entry.file_name().as_encoded_bytes()).is_some() {
            continue;
        }
        let path = entry.path();
        let (Some(name), Some("db")) = (
            path.file_stem().and_then(|stem| stem.to_str()),
            path.extension().and_then(|extension| extension.to_str()),
        ) else {
            continue;
        };
        let key = recovery_public_key(&path).map_err(|err| {
            anyhow!(
                "Cannot tell whether the backup \"{name}\" in this configuration directory \
                     is this one: {err:#}"
            )
        })?;
        if key.as_bytes() == keys.public_key.as_bytes() {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}

/// The generation of the newest head at the destination of `store`, when it
/// is above `asked` and is a head of this destination (`ident`) that the
/// catalog key of `keys` authenticates. What cannot be listed or read is
/// none: the head asked for is all a recovery needs, and a run refuses the
/// destination by what it holds all the same.
async fn newer_head(
    store: &Store,
    keys: &BackupKeys,
    ident: [u8; 16],
    asked: Generation,
) -> Option<u64> {
    let newest = store
        .highest()
        .await
        .ok()
        .flatten()
        .filter(|newest| *newest > asked)?;
    read_head(store, keys, ident, newest)
        .await
        .ok()
        .map(|_| newest.get())
}

pub(in crate::engine) async fn read_head(
    store: &Store,
    keys: &BackupKeys,
    ident: [u8; 16],
    generation: Generation,
) -> Result<(Head, [u8; 32])> {
    const WHOLE_HEAD_LEN: u64 = 113;
    let bytes = store
        .get_small(
            &ObjectKey::Head(generation),
            &[HEAD_LEN as u64, WHOLE_HEAD_LEN],
        )
        .await?;
    anyhow::ensure!(
        bytes.len() as u64 != WHOLE_HEAD_LEN,
        "recovery needs a paged publication"
    );
    let head = Head::decode(&keys.catalog_key, &bytes, generation, ident)?;
    Ok((head, *blake3::hash(&bytes).as_bytes()))
}

const READER_IMAGE_FILE: &str = "reader-catalog.sqlite";
pub(in crate::engine) const MAX_READER_ADVANCES: u8 = 3;

pub(in crate::engine) struct ReaderImage {
    pub(in crate::engine) directory: ScratchDirectory,
    pub(in crate::engine) catalog: SqliteCatalog,
}

impl Drop for ReaderImage {
    fn drop(&mut self) {
        if let Err(err) = self.directory.close() {
            tracing::warn!(error = %err, "cannot remove reader catalog scratch");
        }
    }
}

struct ReaderStaging(Option<ScratchDirectory>);

impl ReaderStaging {
    fn directory(&mut self) -> Result<&mut ScratchDirectory> {
        self.0
            .as_mut()
            .context("reader staging was already handed off")
    }

    fn take(&mut self) -> Result<ScratchDirectory> {
        self.0
            .take()
            .context("reader staging was already handed off")
    }
}

impl Drop for ReaderStaging {
    fn drop(&mut self) {
        if let Some(directory) = &self.0
            && let Err(err) = directory.close()
        {
            tracing::warn!(error = %err, "cannot remove reader catalog scratch");
        }
    }
}

/// Stage a newer authenticated image for a reader that still needs content.
pub(in crate::engine) async fn stage_reader_image(
    store: &Store,
    keys: &BackupKeys,
    temp_dir: &Path,
    version: i64,
    head: Head,
    format: i64,
) -> Result<ReaderImage> {
    let (directory, scratch) = crate::engine::scratch::scratch(temp_dir)?;
    let mut staging = ReaderStaging(Some(directory));
    staging
        .directory()?
        .create_database_file(READER_IMAGE_FILE)?;
    let prepared = async {
        let file = assemble(
            store,
            head,
            keys,
            &scratch,
            staging.directory()?.database_file()?,
        )
        .await?;
        file.sync_all()?;
        drop(file);
        let catalog = SqliteCatalog::open_private_image(
            &staging.directory()?.path().join(READER_IMAGE_FILE),
        )?;
        anyhow::ensure!(
            catalog.format()? == format,
            "The newer catalog has another format"
        );
        anyhow::ensure!(
            catalog.public_key()?.as_bytes() == keys.public_key.as_bytes()
                && catalog.latest_version()? == Some(i64::try_from(head.version)?)
                && catalog.is_completed_version(version)?,
            "the newer catalog does not keep the selected version"
        );
        catalog.check()?;
        Ok::<_, anyhow::Error>(catalog)
    }
    .await;
    let catalog = match prepared {
        Ok(catalog) => catalog,
        Err(err) => {
            return match staging.directory()?.close() {
                Ok(()) => {
                    staging.take()?;
                    Err(err)
                }
                Err(close) => Err(err.context(format!("and staging was not removed: {close:#}"))),
            };
        }
    };
    Ok(ReaderImage {
        directory: staging.take()?,
        catalog,
    })
}

/// A recovered catalog in its staging directory, adopted.
struct Staged {
    at: String,
    /// What the destination recovered from is called (its label).
    shown: String,
    rebound: Rebound,
    destinations: Vec<Destination>,
    /// The other local destinations on record, as they were, and those of
    /// them that led to the directory read.
    others: Vec<String>,
    aliases: Vec<String>,
    /// The other S3 destinations on record that could not be looked at.
    unread: Vec<String>,
}

/// How a recovery knows the destination it read.
enum Binding {
    /// A disk: which directory (device and number) the store holds.
    Local { directory: (u64, u64) },
    /// An S3 destination: by its canonical target, and its marker, which is
    /// read again before the catalog is put in place.
    Remote,
}

/// What a recovery found at the destination, authenticated: its identity, the
/// head it recovers by, and the store that holds the image.
struct Found {
    ident: [u8; 16],
    /// How the destination read is known.
    binding: Binding,
    /// The store it was read through, held to it.
    store: Store,
    /// The generation of a head there newer than the one recovered by, when
    /// an older one was asked for and the newest there is a head of this
    /// destination.
    newer: Option<u64>,
    head: Head,
    head_digest: [u8; 32],
    advances: u8,
}

impl Found {
    async fn final_check(&mut self, keys: &BackupKeys, explicit: bool) -> Result<bool> {
        if !explicit && !self.head_still_there(keys).await? {
            return self.follow_retired(keys, explicit).await;
        }
        if !explicit && self.advance(keys).await? {
            return Ok(true);
        }
        // Check the selected digest after the final listing, just before install.
        if !self.head_still_there(keys).await? {
            return self.follow_retired(keys, explicit).await;
        }
        Ok(false)
    }

    async fn follow_retired(&mut self, keys: &BackupKeys, explicit: bool) -> Result<bool> {
        anyhow::ensure!(!explicit, "the selected head was retired during recovery");
        anyhow::ensure!(
            self.advance(keys).await?,
            "the selected head was retired during recovery"
        );
        Ok(true)
    }

    /// Read and check, at the destination `from` of the backup that `keys`
    /// are of, the marker, the head of `generation` (the latest without
    /// one).
    async fn at(
        kind: DestinationKind,
        from: &str,
        generation: Option<u64>,
        keys: &BackupKeys,
    ) -> Result<Self> {
        let namespace = Namespace::of(&keys.public_key);
        let store = Store::open(kind, from, &namespace)
            .map_err(|err| anyhow!("{from}: {err:#}"))?
            .ok_or_else(|| anyhow!("{from} has no store"))?;
        // A namespace that is not there is a backup of another phrase, or a
        // disk that is not mounted: nothing of this backup is there.
        let store = store.pinned().await.map_err(|err| {
            anyhow!(
                "No backup of this recovery phrase is at {from} (another phrase's, or a disk \
                 that is not mounted): {err:#}"
            )
        })?;

        let marker = store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await
            .map_err(|err| anyhow!("{from}: the marker of the destination: {err:#}"))?;
        let ident =
            read_marker(&keys.catalog_key, &marker).map_err(|err| anyhow!("{from}: {err:#}"))?;

        let binding = match kind {
            DestinationKind::S3 => Binding::Remote,
            _ => Binding::Local {
                directory: store
                    .held_identity()?
                    .ok_or_else(|| anyhow!("{from}: the destination is not held"))?,
            },
        };

        let explicit = generation.is_some();
        let (mut generation, newer) = match generation {
            None => {
                let newest = store.highest().await?.ok_or_else(|| {
                    anyhow!("{from}: no catalog of the backup was published there")
                })?;
                (newest, None)
            }
            Some(asked) => {
                let asked = Generation::new(asked)?;
                (asked, newer_head(&store, keys, ident, asked).await)
            }
        };
        let mut advances = 0;
        let (head, head_digest) = loop {
            match read_head(&store, keys, ident, generation).await {
                Ok(found) => break found,
                Err(err) if !explicit && advances < MAX_READER_ADVANCES => {
                    let next = store.highest().await?;
                    let Some(next) = next.filter(|next| *next > generation) else {
                        return Err(err).with_context(|| format!("{from}: head {generation}"));
                    };
                    generation = next;
                    advances += 1;
                }
                Err(err) => return Err(err).with_context(|| format!("{from}: head {generation}")),
            }
        };
        Ok(Self {
            ident,
            binding,
            store,
            newer,
            head,
            head_digest,
            advances,
        })
    }

    async fn advance(&mut self, keys: &BackupKeys) -> Result<bool> {
        loop {
            let newest = match self.store.highest().await? {
                Some(newest) if newest > self.head.generation => newest,
                Some(newest) if newest == self.head.generation => return Ok(false),
                Some(_) => anyhow::bail!("the selected head is above the listed highest head"),
                None => anyhow::bail!("the selected head is absent from the head listing"),
            };
            anyhow::ensure!(
                self.advances < MAX_READER_ADVANCES,
                "the catalog advanced too many times during recovery"
            );
            self.advances += 1;
            match read_head(&self.store, keys, self.ident, newest).await {
                Ok((head, digest)) => {
                    self.head = head;
                    self.head_digest = digest;
                    return Ok(true);
                }
                Err(err) => {
                    let relisted = self.store.highest().await?;
                    anyhow::ensure!(
                        relisted.is_some_and(|head| head > newest),
                        "the listed newer head could not be authenticated: {err:#}"
                    );
                }
            }
        }
    }

    async fn head_still_there(&self, keys: &BackupKeys) -> Result<bool> {
        match read_head(&self.store, keys, self.ident, self.head.generation).await {
            Ok((_, digest)) => Ok(digest == self.head_digest),
            Err(err) => match self
                .store
                .head(&ObjectKey::Head(self.head.generation))
                .await
            {
                Ok(None) => Ok(false),
                Ok(Some(_)) => Err(err.context("the selected head could not be confirmed")),
                Err(check) => Err(err.context(format!(
                    "the selected head could not be confirmed: {check:#}"
                ))),
            },
        }
    }

    /// Reconstruct the image in staging before opening it as a catalog.
    async fn open_into(
        &self,
        staging: &Staging,
        keys: &BackupKeys,
        config_dir: &Path,
    ) -> Result<Vec<Destination>> {
        let path = staging.catalog();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let scratch = Scratch::ready(config_dir.to_path_buf())?;
        let file = assemble(&self.store, self.head, keys, &scratch, file).await?;
        file.sync_all()?;
        drop(file);

        migrate::bring_forward_private(&path)?;
        let catalog = SqliteCatalog::open(&path)?;
        // The bytes are compared: a key is wrapped to the bytes on record.
        if catalog.public_key()?.as_bytes() != keys.public_key.as_bytes() {
            return Err(anyhow!(
                "the recovered catalog is not of this recovery phrase"
            ));
        }
        catalog.check()?;
        catalog.destinations()
    }

    /// What the marker at each other S3 destination on record says, when the
    /// destination read is an S3 destination: another target may be the same
    /// place (another name of its host, a legacy spelling). Nothing for a
    /// disk: an S3 destination is not one.
    async fn probe(&self, on_record: &[Destination], keys: &BackupKeys) -> Vec<(i64, Probed)> {
        if !matches!(self.binding, Binding::Remote) {
            return Vec::new();
        }
        let namespace = Namespace::of(&keys.public_key);
        let mut probed = Vec::new();
        for dest in on_record {
            if dest.kind == DestinationKind::S3 && dest.ident != Some(self.ident) {
                let what = probe(&dest.target, &namespace, keys, self.ident).await;
                probed.push((dest.id, what));
            }
        }
        probed
    }

    /// Adopt the catalog in `staging` as the catalog recovered from `from`.
    /// The catalog is left as one file, closed, and what is told of it is
    /// read before.
    fn adopt(
        &self,
        staging: &Staging,
        from: &str,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
    ) -> Result<Staged> {
        let path = staging.catalog();
        let catalog = SqliteCatalog::open(&path)?;
        let (at, others, aliases, unread) = match self.binding {
            Binding::Local { directory } => {
                let (at, others, aliases) = self.local_place(from, on_record, directory)?;
                (at, others, aliases, Vec::new())
            }
            Binding::Remote => {
                let (at, aliases, unread) = self.remote_place(from, on_record, probed);
                (at, Vec::new(), aliases, unread)
            }
        };
        let rebound = catalog.adopt_recovered(&RecoveredFrom {
            ident: self.ident,
            target: &at,
            aliases: &aliases,
            generation: self.head.generation.get(),
            head_digest: self.head_digest,
            manifest: self.head.manifest,
            image_commitment: self.head.image_commitment,
            latest_version: self.head.version,
        })?;
        let destinations = catalog.destinations()?;
        drop(catalog);
        SqliteCatalog::fold_into_file(&path)?;
        // By its label: the path on record that leads to it may be one an
        // earlier release took, which may name S3.
        let shown = destinations
            .iter()
            .find(|dest| dest.target == at)
            .map_or_else(|| "the destination".to_string(), Destination::label);
        Ok(Staged {
            at,
            shown,
            rebound,
            destinations,
            others,
            aliases,
            unread,
        })
    }

    /// Where the disk read is on record, the other disks on record, and those
    /// of them that lead to it. Told by the directory that was read, which
    /// the store holds, not by where a path leads now: the destination stays
    /// where it is on record when that leads to it, and any other on record
    /// that leads to it (a link to it, another spelling) is detached. A path
    /// that leads elsewhere now is not taken.
    fn local_place(
        &self,
        from: &str,
        on_record: &[Destination],
        directory: (u64, u64),
    ) -> Result<(String, Vec<String>, Vec<String>)> {
        let read = |target: &str| directory_of(target) == Some(directory);
        let at = match on_record
            .iter()
            .find(|dest| dest.ident == Some(self.ident) && dest.kind == DestinationKind::Filesystem)
        {
            Some(source) if read(&source.target) => source.target.clone(),
            _ if read(from) => from.to_string(),
            _ => {
                return Err(anyhow!(
                    "{from} leads to another directory than the one recovered from: it changed \
                     meanwhile"
                ));
            }
        };
        let others: Vec<String> = on_record
            .iter()
            .filter(|dest| dest.kind == DestinationKind::Filesystem)
            .filter(|dest| dest.ident != Some(self.ident) && dest.target != at)
            .map(|dest| dest.target.clone())
            .collect();
        let aliases: Vec<String> = others
            .iter()
            .filter(|target| read(target))
            .cloned()
            .collect();
        Ok((at, others, aliases))
    }

    /// Where the S3 destination read is on record (its canonical target,
    /// which `from` is), the other S3 destinations on record that are the
    /// same place (the same spelling, or the marker read), and the labels of
    /// those that could not be looked at.
    fn remote_place(
        &self,
        from: &str,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
    ) -> (String, Vec<String>, Vec<String>) {
        let at = from.to_string();
        let mut aliases = Vec::new();
        let mut unread = Vec::new();
        for dest in on_record {
            if dest.kind != DestinationKind::S3
                || dest.ident == Some(self.ident)
                || dest.target == at
            {
                continue;
            }
            let spelled = crate::storage::s3::target::S3Target::parse(&dest.target)
                .is_ok_and(|target| target.to_string() == at);
            let found = probed
                .iter()
                .find(|(id, _)| *id == dest.id)
                .map(|(_, what)| what);
            match found {
                _ if spelled => aliases.push(dest.target.clone()),
                Some(Probed::Same) => aliases.push(dest.target.clone()),
                Some(Probed::Other) => {}
                Some(Probed::Unread) | None => unread.push(dest.label()),
            }
        }
        (at, aliases, unread)
    }

    /// Whether the destination read is where `staged` was adopted for: a
    /// disk's paths on record lead where they led then (the destination's to
    /// the directory read, and no other one there but those that were
    /// detached), and an S3 destination still has the marker read, and each
    /// other S3 destination on record says what it said when it was detached,
    /// removed or kept (`probed`). Looked at again just before the catalog is
    /// put in place; a change after that is told by the next run, which
    /// refuses a destination whose marker is not its own.
    ///
    /// # Errors
    /// Returns an error if one of them changed.
    async fn unchanged(
        &self,
        staged: &Staged,
        keys: &BackupKeys,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
    ) -> Result<()> {
        let same = match self.binding {
            Binding::Local { directory } => {
                let read = |target: &str| directory_of(target) == Some(directory);
                let aliases: Vec<&String> =
                    staged.others.iter().filter(|target| read(target)).collect();
                read(&staged.at) && aliases.iter().copied().eq(staged.aliases.iter())
            }
            Binding::Remote => {
                let marker = self
                    .store
                    .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
                    .await
                    .map_err(|err| {
                        anyhow!("{}: the marker of the destination: {err:#}", staged.shown)
                    })?;
                read_marker(&keys.catalog_key, &marker).is_ok_and(|ident| ident == self.ident)
                    && self.probe(on_record, keys).await == probed
            }
        };
        if same {
            Ok(())
        } else {
            Err(anyhow!(
                "The destinations changed while the backup was recovered from {}: a path on \
                 record leads to another directory than it did, or a marker there or at \
                 another destination on record is another. Recover it again",
                staged.shown
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    mod paged;
    use super::*;
    use crate::engine::{
        create::{CreateBackupRequest, created as create},
        restore::{RestoreOptions, restore, select},
        run::{IgnoreRules, RunBackupRequest, run},
        testing::{TempRoot, namespace_dir},
    };
    use crate::utils::hash::BlobDigest;
    use std::{fs, os::unix::fs::PermissionsExt};

    struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        phrase: String,
    }

    /// A backup `t` of a source with two files, at two destinations, run
    /// once: each destination holds the catalog it published.
    async fn fixture() -> Result<Fixture> {
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(src.join("dir"))?;
        fs::write(src.join("a.txt"), b"the first file")?;
        let long: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        fs::write(src.join("dir").join("b.bin"), long)?;
        let dests: Vec<PathBuf> = (0..2)
            .map(|i| tmp.path().join(format!("dest{i}")))
            .collect();
        let created = create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let fx = Fixture {
            tmp,
            cfg,
            src,
            dests,
            phrase: created.recovery_phrase,
        };
        run_in(&fx.cfg).await?;
        Ok(fx)
    }

    /// Run the backup `t` of `cfg`, with its cached keys.
    async fn run_in(cfg: &Path) -> Result<()> {
        let keys = wkey::cached_keys(cfg, "t")?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(cfg, "t")?,
        })
        .await?;
        Ok(())
    }

    impl Fixture {
        fn dest(&self, index: usize) -> Result<&PathBuf> {
            self.dests
                .get(index)
                .ok_or_else(|| anyhow!("no destination {index}"))
        }

        /// A configuration directory of a host that has nothing of the backup.
        fn other_host(&self, name: &str) -> Result<PathBuf> {
            let cfg = self.tmp.path().join(name);
            fs::create_dir_all(&cfg)?;
            Ok(cfg)
        }

        /// Recover `t` into `cfg` from `from`, with `phrase`.
        async fn recover(
            &self,
            cfg: &Path,
            from: &Path,
            generation: Option<u64>,
            phrase: &str,
        ) -> Result<Recovered> {
            let phrase = Zeroizing::new(phrase.to_string());
            Recovery::begin(cfg, "t")?
                .recover(&from.to_string_lossy(), generation, move || Ok(phrase))
                .await
        }

        /// Restore every file of `version` (the latest without one) of `t`
        /// in `cfg` into `out`, and give the bytes of `a.txt` and `dir/b.bin`.
        async fn restored(
            &self,
            cfg: &Path,
            out: &Path,
            version: Option<i64>,
        ) -> Result<(Vec<u8>, Vec<u8>)> {
            self.restore_version(cfg, out, version).await?;
            let at = out.join(self.src.strip_prefix("/")?);
            Ok((
                fs::read(at.join("a.txt"))?,
                fs::read(at.join("dir").join("b.bin"))?,
            ))
        }

        async fn restore_version(
            &self,
            cfg: &Path,
            out: &Path,
            version: Option<i64>,
        ) -> Result<()> {
            let selection =
                select(cfg, "t", None, version)?.ok_or_else(|| anyhow!("no version"))?;
            let mnemonic = Mnemonic::parse_in_normalized(Language::English, &self.phrase)?;
            let report = restore(
                selection,
                &mnemonic,
                &RestoreOptions {
                    temp_dir: None,
                    into: out.to_path_buf(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert!(report.failed.is_empty(), "{:?}", report.failed);
            Ok(())
        }
    }

    /// Nothing of the backup `t` is in `cfg`: no catalog, no key cache, no
    /// staging directory.
    fn nothing_in(cfg: &Path) -> Result<()> {
        let left: Vec<String> = fs::read_dir(cfg)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|name| name != "t.lock")
            .collect();
        assert_eq!(left, Vec::<String>::new());
        Ok(())
    }

    /// Write `bytes` at `path`, in the place of the object there, if one is.
    fn overwrite(path: &Path, bytes: &[u8]) -> Result<()> {
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    /// A recovery is from a path or an S3 target, each in the spelling it
    /// is on record in; a value that may name S3 and is not a target is
    /// refused, and never shown.
    #[test]
    fn a_recovery_is_from_a_path_or_an_s3_target() -> Result<()> {
        assert_eq!(
            place_of("s3://host/bucket/a/")?,
            (DestinationKind::S3, "s3://host/bucket/a".to_string())
        );
        assert_eq!(
            place_of("/mnt/a")?,
            (DestinationKind::Filesystem, "/mnt/a".to_string())
        );
        for refused in [
            "s3://KEY:CANARY@host/bucket",
            "/mnt/s3:CANARY",
            "https://CANARY",
        ] {
            let Err(err) = place_of(refused) else {
                return Err(anyhow!("a value that is not a target was taken"));
            };
            assert!(!format!("{err:#}").contains("CANARY"), "{err:#}");
        }
        assert!(place_of("relative").is_err());
        assert!(place_of(&DestinationKind::detached_target(&[1; 16])).is_err());
        Ok(())
    }

    /// With the host, the sources and every other destination gone, a backup
    /// is recovered from one destination, and its files restored from there
    /// alone, byte for byte.
    #[tokio::test]
    async fn a_backup_is_recovered_from_one_destination_alone() -> Result<()> {
        let fx = fixture().await?;
        let a = fs::read(fx.src.join("a.txt"))?;
        let b = fs::read(fx.src.join("dir").join("b.bin"))?;
        fs::remove_dir_all(&fx.src)?;
        fs::remove_dir_all(fx.dest(1)?)?;
        fs::remove_dir_all(&fx.cfg)?;

        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!((recovered.version, recovered.generation), (1, 1));
        assert_eq!(
            recovered.rebound,
            Rebound {
                held: Some(1),
                ..Rebound::default()
            }
        );
        assert_eq!(Path::new(&recovered.at), fx.dest(0)?.as_path());
        assert_eq!(recovered.destinations.len(), 2);
        assert!(wkey::wkey_path(&cfg, "t").is_file());

        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?, (a, b));
        Ok(())
    }

    /// The first run after a recovery publishes the catalog again at the
    /// destination it came from, and takes the other destination, which got
    /// the same publication, for one of this catalog.
    #[tokio::test]
    async fn a_run_after_a_recovery_publishes_again_everywhere() -> Result<()> {
        let fx = fixture().await?;
        let cfg = fx.other_host("new-host")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let from = fx.dest(0)?.to_string_lossy().into_owned();
        let source = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == from)
            .ok_or_else(|| anyhow!("the source is not on record"))?;
        assert_eq!(source.heads.acked_gen, 0);
        assert_eq!(
            source.heads.floor.map(|(generation, _)| generation),
            Some(1)
        );
        drop(catalog);

        run_in(&cfg).await?;
        for dest in &fx.dests {
            let heads = namespace_dir(dest)?.join("heads");
            assert!(heads.join("2").is_file(), "{}", dest.display());
        }
        let report = crate::engine::verify::verify(&cfg, "t", None, None).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.missing, report.lost_catalogs.len()), (0, 0));
        Ok(())
    }

    /// What is not the catalog the head names, a phrase of another backup,
    /// and a destination without its marker give nothing: the recovery
    /// fails, and nothing of the backup is left.
    #[tokio::test]
    async fn nothing_is_recovered_from_what_cannot_be_trusted() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let namespace = namespace_dir(from)?;
        let keys = crate::engine::catalog_pages::testing::keys(&fx.phrase)?;
        let store = Store::open(
            DestinationKind::Filesystem,
            &from.to_string_lossy(),
            &Namespace::of(&keys.public_key),
        )?
        .context("missing store")?;
        let marker = fs::read(namespace.join("destination"))?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(1)?).await?;
        let catalog = paged::object_path(&namespace, "catalog-manifests", head.manifest)?;
        let sealed = fs::read(&catalog)?;
        let cfg = fx.other_host("new-host")?;

        let refused = |result: Result<Recovered>, why: &str| -> Result<()> {
            match result {
                Ok(_) => Err(anyhow!("recovered, expected: {why}")),
                Err(err) if format!("{err:#}").contains(why) => nothing_in(&cfg),
                Err(err) => Err(anyhow!("{err:#}, expected: {why}")),
            }
        };

        let mut changed = sealed.clone();
        if let Some(byte) = changed.get_mut(200) {
            *byte ^= 1;
        }
        overwrite(&catalog, &changed)?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is damaged")?;
        overwrite(&catalog, sealed.get(..sealed.len() - 1).unwrap_or_default())?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is damaged")?;
        fs::remove_file(&catalog)?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is gone")?;
        overwrite(&catalog, &sealed)?;

        let other = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
        refused(
            fx.recover(&cfg, from, None, &other.to_string()).await,
            "No backup of this recovery phrase",
        )?;
        refused(
            fx.recover(&cfg, from, None, "not a phrase").await,
            "Invalid",
        )?;

        let marker = namespace.join("destination");
        let kept = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "the marker")?;
        overwrite(&marker, &kept)?;

        // The head of one destination is not taken at the other.
        let head = namespace.join("heads").join("1");
        let ours = fs::read(&head)?;
        overwrite(
            &head,
            &fs::read(namespace_dir(fx.dest(1)?)?.join("heads").join("1"))?,
        )?;
        refused(
            fx.recover(&cfg, from, None, &fx.phrase).await,
            "published at another destination",
        )?;
        overwrite(&head, &ours)?;

        fx.recover(&cfg, from, None, &fx.phrase).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_sealed_catalog_of_another_format_is_refused() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let cfg = fx.other_host("new-host")?;
        let snapshot = fx.tmp.path().join("snapshot");
        SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?.paged_snapshot_into(&snapshot)?;
        rusqlite::Connection::open(&snapshot)?.pragma_update(None, "user_version", 31)?;
        paged::publish_snapshot(&fx, &snapshot, 2, 1).await?;
        let Err(err) = fx.recover(&cfg, from, None, &fx.phrase).await else {
            return Err(anyhow!("recovered a format-31 catalog"));
        };
        assert!(
            format!("{err:#}").contains("Catalog format 31 is not supported"),
            "{err:#}"
        );
        nothing_in(&cfg)
    }

    #[tokio::test]
    async fn migration_in_recovery_preserves_the_fetched_image_and_reads_an_older_peer()
    -> Result<()> {
        use crate::{
            db::sqlite::{
                CATALOG_FORMAT,
                migrate::{Formats, Migration, test_formats},
            },
            engine::{catalog_pages::testing as pages, lock::reader_lock, testing::tree},
        };
        const SCHEMA: &str = include_str!("../../tests/fixtures/catalog/schema-45.sql");
        let fx = fixture().await?;
        let cfg = fx.other_host("migrated-recovery")?;
        let peer = cfg.join("peer.db");
        let other = SqliteCatalog::initialize(&peer)?;
        let peer_key = x25519_dalek::PublicKey::from([42; 32]);
        other.save_public_key(&peer_key)?;
        drop(other);
        SqliteCatalog::fold_into_file(&peer)?;
        let _peer_lock = reader_lock(&peer, true)?;
        rusqlite::Connection::open(&peer)?.pragma_update(
            None,
            "user_version",
            CATALOG_FORMAT - 1,
        )?;

        let snapshot = fx.tmp.path().join("older-image");
        pages::snapshot(&fx.cfg, &snapshot)?;
        rusqlite::Connection::open(&snapshot)?.pragma_update(
            None,
            "user_version",
            CATALOG_FORMAT - 1,
        )?;
        let from = fx.dest(0)?;
        let store = crate::storage::local::LocalStore::new(namespace_dir(from)?);
        let keys = pages::keys(&fx.phrase)?;
        let marker = store
            .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
        let before = tree(from)?;
        let _formats = test_formats(Formats {
            oldest: CATALOG_FORMAT - 1,
            current: CATALOG_FORMAT,
            schemas: &[SCHEMA, SCHEMA],
            steps: &[Migration {
                release: "test",
                apply: |tx, _| {
                    anyhow::ensure!(
                        tx.execute("DELETE FROM StatCache", [])? > 0,
                        "The image has no cache"
                    );
                    Ok(())
                },
            }],
        });
        assert_eq!(recovery_public_key(&peer)?, peer_key);
        let recovered = fx.recover(&cfg, from, Some(2), &fx.phrase).await?;
        assert_eq!((recovered.generation, recovered.version), (2, 1));
        assert_eq!(tree(from)?, before);
        assert!(!cfg.join("t.db.format-44").exists());
        let local = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        assert_eq!(local.format()?, CATALOG_FORMAT);
        let source = local
            .destinations()?
            .into_iter()
            .find(|dest| dest.ident == Some(ident))
            .context("rebound source")?;
        assert_eq!(
            local.head_evidence(source.id, 2)?.image_commitment,
            Some(head.image_commitment)
        );
        let cached: i64 = rusqlite::Connection::open(local.db_path())?.query_row(
            "SELECT count(*) FROM StatCache",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(cached, 0);
        Ok(())
    }

    #[tokio::test]
    async fn migration_restore_replan_leaves_a_different_format_unused() -> Result<()> {
        use crate::{
            db::sqlite::CATALOG_FORMAT,
            engine::{catalog_pages::testing as pages, scratch::existing_scratch},
            storage::local::LocalStore,
        };
        let fx = fixture().await?;
        let snapshot = fx.tmp.path().join("other-format");
        pages::snapshot(&fx.cfg, &snapshot)?;
        rusqlite::Connection::open(&snapshot)?.pragma_update(
            None,
            "user_version",
            CATALOG_FORMAT - 1,
        )?;
        let store = Store::Local(LocalStore::new(namespace_dir(fx.dest(0)?)?));
        let keys = pages::keys(&fx.phrase)?;
        let marker = store
            .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
        let Err(err) = stage_reader_image(&store, &keys, &fx.cfg, 1, head, CATALOG_FORMAT).await
        else {
            anyhow::bail!("The reader used another format");
        };
        assert!(format!("{err:#}").contains("format 44"), "{err:#}");
        assert_eq!(existing_scratch(&fx.cfg, |_| {}), Vec::<PathBuf>::new());
        assert_eq!(
            SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?.format()?,
            CATALOG_FORMAT
        );
        Ok(())
    }

    #[tokio::test]
    async fn publication_refuses_an_eight_kib_catalog() -> Result<()> {
        let fx = fixture().await?;
        let db = fx.cfg.join("t.db");
        {
            let conn = rusqlite::Connection::open(&db)?;
            conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA page_size = 8192; VACUUM;")?;
            let size: u32 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
            assert_eq!(size, 8192);
        }
        let paged =
            crate::engine::catalog_pages::testing::snapshot(&fx.cfg, &fx.tmp.path().join("paged"));
        assert!(paged.is_err_and(|err| err.to_string().contains("must use 4 KiB pages")));
        let latest = b"the first file, changed";
        fs::write(fx.src.join("a.txt"), latest)?;
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!((recovered.generation, recovered.version), (1, 1));
        assert!(!namespace_dir(fx.dest(0)?)?.join("heads/2").exists());
        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, b"the first file");
        Ok(())
    }

    /// A disk that is at another path than on record is recovered from where
    /// it is: it takes that path, and the destination that was on record
    /// there is detached, its records kept.
    #[tokio::test]
    async fn a_moved_disk_takes_the_path_it_is_at() -> Result<()> {
        let fx = fixture().await?;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        let a_out = fs::read(fx.src.join("a.txt"))?;
        // Only the first disk is left, and it is mounted where the second was.
        fs::remove_dir_all(b)?;
        fs::rename(a, b)?;

        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, b, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, 1);
        let (b_target, a_target) = (b.to_string_lossy(), a.to_string_lossy());
        assert_eq!(recovered.rebound.moved_from.as_deref(), Some(&*a_target));
        let [(was, detached)] =
            <[(String, String); 1]>::try_from(recovered.rebound.detached.clone())
                .map_err(|detached| anyhow!("detached: {detached:?}"))?;
        assert_eq!(was, b_target);
        assert!(detached.starts_with("detached:"), "{detached}");
        let kinds: Vec<(String, DestinationKind)> = recovered
            .destinations
            .iter()
            .map(|dest| (dest.target.clone(), dest.kind))
            .collect();
        assert!(kinds.contains(&(b_target.into_owned(), DestinationKind::Filesystem)));
        assert!(kinds.contains(&(detached, DestinationKind::Detached)));

        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, a_out);
        // A run goes on at the disk it has; the detached one is left alone.
        run_in(&cfg).await?;
        Ok(())
    }

    /// Add the destination `target` to the backup `t` of `cfg`.
    fn add_destination(cfg: &Path, target: &Path) -> Result<Vec<String>> {
        let edited = crate::engine::edit::edit(crate::engine::edit::EditBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![target.to_string_lossy().into_owned()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            ask_phrase: None,
        })?;
        Ok(edited.destinations)
    }

    /// A detached destination is at its disk again when the disk is added
    /// where it is: its marker says which destination it is, which keeps its
    /// records and the head it may not go below, and the next run takes it.
    #[tokio::test]
    async fn a_detached_disk_is_added_again_where_it_is() -> Result<()> {
        let fx = fixture().await?;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        // The second disk is moved away, and the first is mounted where it was.
        let elsewhere = fx.tmp.path().join("elsewhere");
        fs::rename(b, &elsewhere)?;
        fs::rename(a, b)?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, b, None, &fx.phrase).await?;
        let [(_, detached)] = <[(String, String); 1]>::try_from(recovered.rebound.detached)
            .map_err(|detached| anyhow!("detached: {detached:?}"))?;
        let before = SqliteCatalog::open_to_read(&cfg.join("t.db"))?
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == detached)
            .ok_or_else(|| anyhow!("the detached destination is not on record"))?;

        let listed = add_destination(&cfg, &elsewhere)?;
        let target = elsewhere.to_string_lossy().into_owned();
        assert!(!listed.contains(&detached), "{listed:?}");
        assert!(listed.contains(&target), "{listed:?}");
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let after = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == target)
            .ok_or_else(|| anyhow!("the disk is not on record"))?;
        assert_eq!(after.id, before.id);
        assert_eq!(after.kind, DestinationKind::Filesystem);
        assert_eq!(after.heads, before.heads);
        let held = catalog
            .version_seals(1)?
            .into_iter()
            .find(|seal| seal.target == target)
            .and_then(|seal| seal.held_at);
        assert!(held.is_some(), "its records went");
        drop(catalog);

        run_in(&cfg).await?;
        let report = crate::engine::verify::verify(&cfg, "t", None, None).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.missing, report.lost_catalogs.len()), (0, 0));
        Ok(())
    }

    /// A disk recovered from through a link to a path on record is that
    /// destination, where it is on record; a disk mounted where another is on
    /// record, reached through a link, detaches that one all the same.
    #[tokio::test]
    async fn a_link_to_a_destination_is_that_destination() -> Result<()> {
        let fx = fixture().await?;
        let generation = 1;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        let link = fx.tmp.path().join("link");
        std::os::unix::fs::symlink(a, &link)?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, &link, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, generation);
        assert_eq!(Path::new(&recovered.at), a.as_path());
        assert_eq!(recovered.rebound.moved_from, None);
        assert_eq!(recovered.rebound.detached, Vec::new());

        // The first disk is mounted where the second was, and reached
        // through a link to there.
        fs::remove_dir_all(b)?;
        fs::rename(a, b)?;
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(b, &link)?;
        let cfg = fx.other_host("another-host")?;
        let recovered = fx.recover(&cfg, &link, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, generation);
        let link_target = link.to_string_lossy().into_owned();
        assert_eq!(recovered.at, link_target);
        let detached: Vec<&str> = recovered
            .rebound
            .detached
            .iter()
            .map(|(was, _)| was.as_str())
            .collect();
        assert_eq!(detached, vec![&*b.to_string_lossy()]);
        run_in(&cfg).await?;
        Ok(())
    }

    /// A catalog of the backup in the configuration directory, under any
    /// name, is not given another: the backup would have two writers.
    #[tokio::test]
    async fn a_backup_is_not_recovered_beside_itself() -> Result<()> {
        let fx = fixture().await?;
        let phrase = Zeroizing::new(fx.phrase.clone());
        let refused = Recovery::begin(&fx.cfg, "alias")?
            .recover(&fx.dest(0)?.to_string_lossy(), None, move || Ok(phrase))
            .await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("The backup \"t\"")),
            "a second catalog of the backup was installed"
        );
        assert!(!fx.cfg.join("alias.db").exists());
        assert!(!wkey::wkey_path(&fx.cfg, "alias").exists());

        // A catalog that cannot be opened might be of the backup: nothing is
        // recovered beside it, and one recovery at a time looks.
        let cfg = fx.other_host("new-host")?;
        fs::write(cfg.join("other.db"), b"not a catalog")?;
        let refused = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("Cannot tell whether")),
            "recovered beside a catalog that could not be told"
        );
        fs::remove_file(cfg.join("other.db"))?;
        let held = lock_directory(&cfg)?;
        let refused = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("Another recovery")),
            "two recoveries at once"
        );
        drop(held);
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        Ok(())
    }

    /// A destination that lacks chunks of the latest version is
    /// recovered from all the same, and says which version it holds whole.
    #[tokio::test]
    async fn a_recovery_tells_which_version_its_destination_holds() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
        // Block pack writes at the first destination while allowing publication.
        let packs = namespace_dir(fx.dest(0)?)?.join("packs");
        let aside = fx.tmp.path().join("old-packs");
        fs::rename(&packs, &aside)?;
        fs::write(&packs, b"in the way")?;
        run_in(&fx.cfg).await?;
        assert_eq!(fs::read(&packs)?, b"in the way");
        fs::remove_file(&packs)?;
        fs::rename(&aside, &packs)?;

        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!(recovered.version, 2);
        assert_eq!(recovered.generation, 2);
        assert_eq!(recovered.rebound.held, Some(1));
        Ok(())
    }

    /// An older publication is recovered from when it is asked for, also
    /// when the latest head cannot be taken.
    #[tokio::test]
    async fn an_older_generation_is_recovered_when_asked() -> Result<()> {
        let fx = fixture().await?;
        let first = fs::read(fx.src.join("a.txt"))?;
        let asked = 1;
        fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
        run_in(&fx.cfg).await?;
        let newer = asked + 1;
        let from = fx.dest(0)?;
        let heads = namespace_dir(from)?.join("heads");
        let latest = heads.join(newer.to_string());
        let genuine = fs::read(&latest)?;
        let corrupt = vec![0; genuine.len()];
        overwrite(&latest, &corrupt)?;

        let cfg = fx.other_host("new-host")?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
        // A newer head that is not one, or not an object, does not keep the
        // one asked for from being recovered, and is not told of.
        let recovered = fx.recover(&cfg, from, Some(asked), &fx.phrase).await?;
        assert_eq!((recovered.version, recovered.generation), (1, asked));
        assert_eq!(recovered.newer, None);
        let aside = fx.tmp.path().join("aside");
        fs::rename(&latest, &aside)?;
        std::os::unix::fs::symlink(&aside, &latest)?;
        let cfg_link = fx.other_host("link-host")?;
        let recovered = fx.recover(&cfg_link, from, Some(asked), &fx.phrase).await?;
        assert_eq!(recovered.newer, None);
        fs::remove_file(&latest)?;
        overwrite(&latest, &genuine)?;
        let cfg_newer = fx.other_host("newer-host")?;
        let recovered = fx
            .recover(&cfg_newer, from, Some(asked), &fx.phrase)
            .await?;
        assert_eq!(recovered.newer, Some(newer));
        overwrite(&latest, &corrupt)?;
        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, first);
        // The destination holds catalogs newer than the recovered one: a run
        // writes nothing there.
        let _ = run_in(&cfg).await;
        assert!(!heads.join((newer + 1).to_string()).exists());
        Ok(())
    }

    /// A recovery stays in the configuration directory it began in, also
    /// when a link to it leads elsewhere meanwhile.
    #[tokio::test]
    async fn a_recovery_stays_in_the_directory_it_began_in() -> Result<()> {
        let fx = fixture().await?;
        let (first, second) = (fx.other_host("first")?, fx.other_host("second")?);
        let link = fx.tmp.path().join("config");
        std::os::unix::fs::symlink(&first, &link)?;
        let recovery = Recovery::begin(&link, "t")?;
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&second, &link)?;
        let phrase = Zeroizing::new(fx.phrase.clone());
        let recovered = recovery
            .recover(&fx.dest(0)?.to_string_lossy(), None, move || Ok(phrase))
            .await?;
        assert_eq!(recovered.db_path, fs::canonicalize(&first)?.join("t.db"));
        assert!(first.join("t.db").is_file() && wkey::wkey_path(&first, "t").is_file());
        assert_eq!(fs::read_dir(&second)?.count(), 0);
        Ok(())
    }

    /// A recovery goes ahead only where nothing of a backup of the name is,
    /// and removes what a recovery of the name that stopped left.
    #[tokio::test]
    async fn a_recovery_needs_the_name_free() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let existing = fx.recover(&fx.cfg, from, None, &fx.phrase).await;
        assert!(
            existing.is_err_and(|err| err.to_string().contains("already exists")),
            "a backup was recovered over another"
        );

        let cfg = fx.other_host("new-host")?;
        let left = Staging::make(&cfg, "t")?;
        fs::write(left.catalog(), b"half a catalog")?;
        fx.recover(&cfg, from, None, &fx.phrase).await?;
        assert!(!left.catalog().exists());
        Ok(())
    }

    #[tokio::test]
    async fn recovery_discards_retiring_rows_and_keeps_their_maps() -> Result<()> {
        let fx = fixture().await?;
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        db.execute(
            "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = 1",
            [],
        )?;
        drop(db);
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("retiring-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let db = rusqlite::Connection::open(recovered.db_path)?;
        let retiring: i64 = db.query_row(
            "SELECT count(*) FROM PackCopies WHERE state = 'retiring'",
            [],
            |row| row.get(0),
        )?;
        let orphaned: i64 =
            db.query_row("SELECT count(*) FROM Packs WHERE orphaned = 1", [], |row| {
                row.get(0)
            })?;
        assert_eq!(retiring, 0);
        assert!(orphaned > 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_recovery_retry_takes_only_an_authenticated_advance_and_is_bounded() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let from = fx
            .dest(0)?
            .to_str()
            .ok_or_else(|| anyhow!("destination path"))?;
        let mut found = Found::at(DestinationKind::Filesystem, from, Some(1), &keys).await?;
        assert!(found.advance(&keys).await?);
        assert_eq!(found.head.generation.get(), 2);
        assert!(!found.advance(&keys).await?);
        fs::write(fx.src.join("a.txt"), b"one more version")?;
        run_in(&fx.cfg).await?;
        found.advances = 3;
        assert!(found.advance(&keys).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_requested_generation_whose_head_was_retired_is_unavailable() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        fs::remove_file(namespace_dir(fx.dest(0)?)?.join("heads/1"))?;
        let cfg = fx.other_host("retired-head")?;
        assert!(
            fx.recover(&cfg, fx.dest(0)?, Some(1), &fx.phrase)
                .await
                .is_err()
        );
        nothing_in(&cfg)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_reader_stages_a_newer_authenticated_image() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let namespace = namespace_dir(fx.dest(0)?)?;
        let store = Store::Local(crate::storage::local::LocalStore::new(namespace));
        let marker = store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(2)?).await?;
        let image = stage_reader_image(
            &store,
            &keys,
            &fx.cfg,
            1,
            head,
            crate::db::sqlite::CATALOG_FORMAT,
        )
        .await?;
        assert_eq!(image.catalog.catalog_generation()?, 2);
        assert_eq!(image.catalog.latest_version()?, Some(2));
        assert!(
            image
                .directory
                .path()
                .join("reader-catalog.sqlite")
                .is_file()
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_reader_piece_fetch_removes_its_partial_catalog() -> Result<()> {
        use crate::engine::catalog_pages::recovery::{PiecePause, READER_PIECE_PAUSE};
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let namespace = namespace_dir(fx.dest(0)?)?;
        let store = Store::Local(crate::storage::local::LocalStore::new(namespace));
        let marker = store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(2)?).await?;
        let pause = std::sync::Arc::new(PiecePause {
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let mut stage = Box::pin(READER_PIECE_PAUSE.scope(
            pause.clone(),
            stage_reader_image(
                &store,
                &keys,
                &fx.cfg,
                1,
                head,
                crate::db::sqlite::CATALOG_FORMAT,
            ),
        ));
        tokio::select! {
            biased;
            () = pause.started.notified() => {},
            _ = &mut stage => anyhow::bail!("reader staging finished early"),
        }
        drop(stage);
        assert_eq!(
            crate::engine::scratch::existing_scratch(&fx.cfg, |_| {}),
            Vec::<PathBuf>::new()
        );
        Ok(())
    }
}
