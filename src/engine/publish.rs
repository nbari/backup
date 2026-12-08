//! Publishing the sealed catalog at the destinations (DESIGN §7), and taking
//! up a publication that a command which was stopped left pending.
//!
//! A publication is on record before anything of it is written: its
//! generation (allocated with it, never used again), the length and BLAKE3 of
//! the sealed catalog, and the BLAKE3 of the head made for each destination it
//! goes to ([`SqliteCatalog::record_publication`]). The sealed catalog is kept
//! in the backup's publication directory (`.{name}.publish/{generation}.catalog`
//! in the configuration directory) until every destination it was meant for
//! has confirmed it, or is given up. Then, at each destination, the catalog is
//! created (or confirmed: the same bytes there are synced again and taken),
//! then the head; only once both returned is the destination given the credit
//! of the generation ([`SqliteCatalog::acknowledge`]), which seals there the
//! versions it holds.
//!
//! The next command takes up what is pending, from the kept catalog, before
//! it writes anything else at a destination. A kept catalog that is gone, or
//! is not the one on record, abandons its publication: the destinations that
//! did not confirm it are owed a new one.

use crate::{
    db::sqlite::{PendingPublication, SqliteCatalog},
    engine::{
        published::{Head, seal_catalog},
        write::Recorder,
    },
    storage::{
        AlreadyThere, BlobStore, Generation, ObjectKey, Store,
        spool::{Scratch, Spooled},
    },
    utils::{format::escaped_path, tag::CatalogKey},
};
use anyhow::{Result, anyhow};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::warn;
use x25519_dalek::PublicKey;

/// A destination that a publication can go to: admitted for the command,
/// its store held to the namespace that was admitted.
pub(crate) struct Outlet<'a> {
    pub dest_id: i64,
    pub name: &'a str,
    pub store: &'a Store,
    /// The identity its heads bind.
    pub ident: [u8; 16],
    /// The highest generation found there when it was admitted.
    pub seen: u64,
}

/// What a command publishes with.
pub(crate) struct Publisher<'a> {
    pub recorder: &'a Recorder,
    pub config_dir: &'a Path,
    pub name: &'a str,
    pub key: &'a Arc<CatalogKey>,
    pub public_key: PublicKey,
    pub scratch: &'a Scratch,
}

/// Why a destination did not get a publication: its id, and the reason.
pub(crate) type Troubles = Vec<(i64, String)>;

/// What [`publish`] did.
#[derive(Debug, Default)]
pub(crate) struct Published {
    /// The destinations that confirmed it, and were credited with it.
    pub reached: Vec<i64>,
    /// Why each of the others did not get it.
    pub troubles: Troubles,
}

impl Published {
    /// Of `troubles` (why a pending publication was not taken up at a
    /// destination), those that are still true: a destination that this
    /// publication reached has a newer one, and owes nothing of the old one.
    pub(crate) fn outstanding(&self, mut troubles: Troubles) -> Troubles {
        troubles.retain(|(dest_id, _)| !self.reached.contains(dest_id));
        troubles
    }
}

/// Take up the publications that are pending at the destinations `outlets`:
/// the catalog and the head are created (or confirmed) there from the kept
/// catalog, and acknowledged. Gives why at each destination where that could
/// not be done: it stays pending there.
///
/// # Errors
/// Returns an error if the catalog cannot be read or written, or the
/// publication directory cannot be used.
pub(crate) async fn resume(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let directory = publisher.directory()?;
    publisher.settle(&directory).await?;
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_publications)
        .await?;
    let mut troubles = Troubles::new();
    for publication in pending {
        let here: Vec<(&Outlet<'_>, [u8; 32])> = publication
            .heads
            .iter()
            .filter_map(|(dest_id, head)| {
                outlets
                    .iter()
                    .find(|outlet| outlet.dest_id == *dest_id)
                    .map(|outlet| (outlet, *head))
            })
            .collect();
        if here.is_empty() {
            continue;
        }
        let Some(catalog) = directory.kept(&publication, publisher.scratch)? else {
            // Lost: given up, and its number with it. A new one is made for
            // the destinations that did not confirm it.
            let generation = publication.generation;
            publisher
                .recorder
                .call(move |catalog| catalog.abandon_publication(generation))
                .await?;
            directory.remove(generation)?;
            continue;
        };
        for (outlet, head) in here {
            let bytes = publisher.head(&publication, outlet)?;
            if *blake3::hash(&bytes).as_bytes() != head {
                troubles.push((
                    outlet.dest_id,
                    format!(
                        "generation {} of the catalog is pending at {}, with a head that is not \
                         the one this catalog makes for it",
                        publication.generation, outlet.name
                    ),
                ));
                continue;
            }
            if let Some(trouble) = publisher
                .put(outlet, publication.generation, &catalog, bytes)
                .await?
            {
                troubles.push((outlet.dest_id, trouble));
            }
        }
    }
    publisher.settle(&directory).await?;
    Ok(troubles)
}

/// Publish the catalog at the destinations `outlets`, when one of them is
/// owed one ([`SqliteCatalog::owed_publication`]): a new generation, sealed,
/// recorded, kept, and then created and acknowledged at each of them.
///
/// # Errors
/// Returns an error if the catalog cannot be read, sealed or written, or the
/// sealed catalog cannot be kept.
pub(crate) async fn publish(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
) -> Result<Published> {
    let ids: Vec<i64> = outlets.iter().map(|outlet| outlet.dest_id).collect();
    let owed = publisher
        .recorder
        .call(move |catalog| catalog.owed_publication(&ids))
        .await?;
    let latest = publisher
        .recorder
        .call(SqliteCatalog::latest_version)
        .await?;
    let (Some(latest), false) = (latest, owed.is_empty()) else {
        return Ok(Published::default());
    };
    let latest_version = u64::try_from(latest)?;

    // A destination at the last generation there is cannot take a newer one:
    // it is left out, and the others are not held back by it.
    let mut troubles = Troubles::new();
    let (open, full): (Vec<&Outlet<'_>>, Vec<&Outlet<'_>>) = outlets
        .iter()
        .partition(|outlet| outlet.seen < crate::db::sqlite::GENERATION_MAX.unsigned_abs());
    for outlet in full {
        troubles.push((
            outlet.dest_id,
            format!(
                "{} holds generation {} of the catalog, the last one there is: no newer one can \
                 be published there. Remove the destination (`backup edit --rm-to`) and add it \
                 again",
                outlet.name, outlet.seen
            ),
        ));
    }
    if open.is_empty() {
        return Ok(Published {
            troubles,
            ..Published::default()
        });
    }
    let seen = open.iter().map(|outlet| outlet.seen).max().unwrap_or(0);
    let allocated = publisher
        .recorder
        .call(move |catalog| catalog.next_generation(seen))
        .await?;
    let Some(generation) = allocated else {
        for outlet in open {
            troubles.push((
                outlet.dest_id,
                format!(
                    "no generation of the catalog is left to publish at {}",
                    outlet.name
                ),
            ));
        }
        return Ok(Published {
            troubles,
            ..Published::default()
        });
    };

    let directory = publisher.directory()?;
    let sealed = publisher.seal(&directory, generation).await?;
    let pending = PendingPublication {
        generation,
        catalog: sealed.digest(),
        latest_version,
        heads: Vec::new(),
    };
    let heads = open
        .iter()
        .map(|outlet| Ok((outlet.dest_id, publisher.head(&pending, outlet)?)))
        .collect::<Result<Vec<_>>>()?;
    let digests: Vec<(i64, [u8; 32])> = heads
        .iter()
        .map(|(dest_id, bytes)| (*dest_id, *blake3::hash(bytes).as_bytes()))
        .collect();
    let catalog = pending.catalog;
    publisher
        .recorder
        .call(move |records| {
            records.record_publication(generation, catalog, latest_version, &digests)
        })
        .await?;
    // On record before it is kept: a kept catalog is always one that is on
    // record. One that cannot be kept is published all the same; what is
    // left pending of it is given up by the next command.
    if let Err(err) = directory.keep(generation, &sealed) {
        warn!("{err:#}");
    }

    let mut reached = Vec::new();
    for (dest_id, bytes) in heads {
        let Some(outlet) = open.iter().find(|outlet| outlet.dest_id == dest_id) else {
            continue;
        };
        match publisher.put(outlet, generation, &sealed, bytes).await? {
            Some(trouble) => troubles.push((dest_id, trouble)),
            None => reached.push(dest_id),
        }
    }
    publisher.settle(&directory).await?;
    Ok(Published { reached, troubles })
}

impl Publisher<'_> {
    fn directory(&self) -> Result<PublicationDir> {
        PublicationDir::open(self.config_dir, self.name)
    }

    /// The head of `publication` at `outlet`, as it is stored.
    fn head(&self, publication: &PendingPublication, outlet: &Outlet<'_>) -> Result<Vec<u8>> {
        Head {
            generation: Generation::new(publication.generation)?,
            version: publication.latest_version,
            destination: outlet.ident,
            catalog_len: publication.catalog.len,
            catalog_digest: publication.catalog.hash,
        }
        .encode(self.key)
    }

    /// Settle the publications that nothing waits for any more, and let their
    /// kept catalogs go.
    async fn settle(&self, directory: &PublicationDir) -> Result<()> {
        let done = self
            .recorder
            .call(SqliteCatalog::settle_publications)
            .await?;
        for generation in done {
            directory.remove(generation)?;
        }
        Ok(())
    }

    /// Seal the catalog as it is now as generation `generation`: a copy of it
    /// is made in the publication directory, sealed, and removed.
    async fn seal(&self, directory: &PublicationDir, generation: u64) -> Result<Spooled> {
        let snapshot = directory.path.join(SNAPSHOT);
        let (public_key, key, scratch) = (self.public_key, self.key.clone(), self.scratch.clone());
        self.recorder
            .call(move |catalog| {
                remove_file(&snapshot)?;
                let sealed = catalog.snapshot_into(&snapshot).and_then(|()| {
                    let mut file = fs::File::open(&snapshot)?;
                    seal_catalog(
                        &mut file,
                        &public_key,
                        &key,
                        Generation::new(generation)?,
                        &scratch,
                    )
                });
                remove_file(&snapshot)?;
                sealed
            })
            .await
    }

    /// Create (or confirm) the sealed catalog `catalog` of `generation` at
    /// `outlet`, then its head `head` there, and acknowledge them. Gives why
    /// when that could not be done.
    async fn put(
        &self,
        outlet: &Outlet<'_>,
        generation: u64,
        catalog: &Spooled,
        head: Vec<u8>,
    ) -> Result<Option<String>> {
        let numbered = Generation::new(generation)?;
        let digest = *blake3::hash(&head).as_bytes();
        let created = match outlet
            .store
            .create_spooled(&ObjectKey::Catalog(numbered), catalog)
            .await
        {
            Ok(()) => {
                outlet
                    .store
                    .create_spooled(&ObjectKey::Head(numbered), &Spooled::of(head))
                    .await
            }
            Err(err) => Err(err),
        };
        match created {
            Ok(()) => {
                let dest_id = outlet.dest_id;
                self.recorder
                    .call(move |records| records.acknowledge(generation, dest_id, &digest))
                    .await?;
                Ok(None)
            }
            Err(err) if err.downcast_ref::<AlreadyThere>().is_some() => Ok(Some(format!(
                "cannot publish generation {generation} of the catalog at {}: another object \
                 has its name there",
                outlet.name
            ))),
            Err(err) => Ok(Some(format!(
                "cannot publish generation {generation} of the catalog at {}: {err:#}",
                outlet.name
            ))),
        }
    }
}

/// The name of the copy of the catalog that is sealed, in the publication
/// directory, while it is made.
const SNAPSHOT: &str = "snapshot";

/// The publication directory of a backup: `.{name}.publish` in the
/// configuration directory, only its owner's. It keeps the sealed catalog of
/// each publication that is pending, as `{generation}.catalog`.
struct PublicationDir {
    path: PathBuf,
}

impl PublicationDir {
    /// The publication directory of the backup `name`, made if it is not
    /// there: a directory of its own, not a link, that only this user has.
    fn open(config_dir: &Path, name: &str) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let path = publication_dir(config_dir, name);
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => sync_directory(config_dir)?,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(anyhow!(
                    "Cannot make the publication directory {}: {err}",
                    escaped_path(&path)
                ));
            }
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir()
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(anyhow!(
                "{} is not a publication directory of this backup (a directory of your own \
                 that only you can use)",
                escaped_path(&path)
            ));
        }
        Ok(Self { path })
    }

    fn file(&self, generation: u64) -> PathBuf {
        self.path.join(format!("{generation}.catalog"))
    }

    /// Keep the sealed catalog `sealed` of the publication `generation`, on
    /// disk with its name.
    fn keep(&self, generation: u64, sealed: &Spooled) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;

        let path = self.file(generation);
        let kept = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            sealed.write_to(&mut file)?;
            file.flush()?;
            file.sync_all()
        })();
        kept.map_err(|err| {
            anyhow!(
                "Cannot keep the sealed catalog {}: {err}",
                escaped_path(&path)
            )
        })?;
        sync_directory(&self.path)
    }

    /// The kept catalog of `publication`, if it is there and is the one on
    /// record.
    fn kept(&self, publication: &PendingPublication, scratch: &Scratch) -> Result<Option<Spooled>> {
        use std::os::unix::fs::OpenOptionsExt;

        let path = self.file(publication.generation);
        let mut file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(anyhow!(
                    "Cannot read the sealed catalog {}: {err}",
                    escaped_path(&path)
                ));
            }
        };
        if !file.metadata()?.is_file() {
            return Ok(None);
        }
        let mut spool = scratch.spool();
        io::copy(&mut file, &mut spool)?;
        let kept = spool.finish();
        Ok((kept.digest() == publication.catalog).then_some(kept))
    }

    /// Let the kept catalog of `generation` go, if it is there.
    fn remove(&self, generation: u64) -> Result<()> {
        remove_file(&self.file(generation))?;
        sync_directory(&self.path)
    }
}

/// The publication directory of the backup `name` in `config_dir`.
pub(crate) fn publication_dir(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join(format!(".{name}.publish"))
}

fn remove_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(anyhow!("Cannot remove {}: {err}", escaped_path(path))),
    }
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| anyhow!("Cannot sync the directory {}: {err}", escaped_path(path)))
}
