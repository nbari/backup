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
//! did not confirm it are owed a new one. A kept catalog that nothing waits
//! for any more is let go by any command that publishes or takes up.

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
    utils::{format::escaped_path, hash::BlobDigest, tag::CatalogKey},
};
use anyhow::{Result, anyhow};
use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::warn;
use x25519_dalek::PublicKey;

mod state;

#[cfg(test)]
pub(in crate::engine) mod tests;

pub(super) use state::{
    Evidence, credited_evidence, pending_state_evidence, withdraw_publication_credit,
};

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
/// not be done: it stays pending there, unless its kept catalog is lost.
///
/// A kept catalog that is gone, is not a file, or is not the one on record
/// gives its publication up (its generation with it): the destinations that
/// did not confirm it are owed a new one. One that cannot be read holds back
/// only the destinations of its publication.
///
/// # Errors
/// Returns an error if the catalog cannot be read or written.
pub(crate) async fn resume(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let mut troubles = resume_paged(publisher, outlets).await?;
    troubles.extend(resume_whole(publisher, outlets).await?);
    Ok(troubles)
}

async fn resume_paged(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let credits = publisher
        .recorder
        .call(SqliteCatalog::credited_publications)
        .await?;
    let mut troubles = Vec::new();
    let mut cancelled_reuse = HashSet::new();
    for attempt in pending {
        let dest_id = attempt.publication.dest_id;
        let Some(outlet) = outlets.iter().find(|outlet| outlet.dest_id == dest_id) else {
            continue;
        };
        if attempt.publication.base.is_some() && cancelled_reuse.contains(&dest_id) {
            continue;
        }
        let generation = attempt.generation;
        let reason = match state::pending_evidence(publisher, attempt, &credits).await {
            // Paged ciphertext is sent once the page publisher is wired.
            Evidence::Valid => "the paged publication awaits upload".to_string(),
            Evidence::Unread(err) => format!("{err:#}"),
            Evidence::Lost => {
                publisher
                    .recorder
                    .call(move |records| {
                        records.require_fresh_publication(dest_id, Some(generation))
                    })
                    .await?;
                cancelled_reuse.insert(dest_id);
                continue;
            }
        };
        troubles.push((
            dest_id,
            format!(
                "generation {generation} of the catalog is pending at {}: {reason}",
                outlet.name
            ),
        ));
    }
    Ok(troubles)
}

async fn resume_whole(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_publications)
        .await?;
    let mut troubles = Troubles::new();
    let mut directory = None;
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
        let generation = publication.generation;
        let not_taken_up = |reason: &str| {
            here.iter()
                .map(|(outlet, _)| {
                    (
                        outlet.dest_id,
                        format!(
                            "generation {generation} of the catalog is pending at {} and cannot \
                             be taken up: {reason}",
                            outlet.name
                        ),
                    )
                })
                .collect::<Vec<_>>()
        };
        let opened = match &directory {
            Some(opened) => opened,
            None => match publisher.make_directory().await {
                Ok(Some(opened)) => directory.insert(opened),
                Ok(None) => continue,
                Err(err) => {
                    troubles.extend(not_taken_up(&format!("{err:#}")));
                    continue;
                }
            },
        };
        let catalog = match opened.kept(&publication, publisher.scratch).await {
            Kept::Found(catalog) => catalog,
            Kept::Lost => {
                let directory = opened.clone();
                publisher
                    .recorder
                    .call(move |catalog| {
                        catalog.abandon_publication(generation)?;
                        directory.remove(generation);
                        Ok(())
                    })
                    .await?;
                continue;
            }
            Kept::Unread(err) => {
                troubles.extend(not_taken_up(&format!("{err:#}")));
                continue;
            }
        };
        for &(outlet, head) in &here {
            let bytes = publisher.head(&publication, outlet)?;
            if *blake3::hash(&bytes).as_bytes() != head {
                troubles.push((
                    outlet.dest_id,
                    format!(
                        "generation {generation} of the catalog is pending at {} and cannot be \
                         taken up: its head on record is not the one this catalog makes for it",
                        outlet.name
                    ),
                ));
                continue;
            }
            if let Some(trouble) = publisher.put(outlet, generation, &catalog, bytes).await? {
                troubles.push((outlet.dest_id, trouble));
            }
        }
    }
    publisher.settle(directory.as_ref()).await?;
    Ok(troubles)
}

/// Publish the catalog at the destinations `outlets`, when one of them is
/// owed one ([`SqliteCatalog::owed_publication`]): a new generation, sealed,
/// recorded, kept, and then created and acknowledged at each of them. What
/// cannot be done here (the publication directory cannot be used, the catalog
/// cannot be sealed) is why at each destination.
///
/// # Errors
/// Returns an error if the catalog cannot be read or written.
pub(crate) async fn publish(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
) -> Result<Published> {
    let pending = publisher
        .recorder
        .call(SqliteCatalog::pending_paged_publications)
        .await?;
    let mut eligible: Vec<_> = outlets
        .iter()
        .filter(|outlet| {
            !pending
                .iter()
                .any(|attempt| attempt.publication.dest_id == outlet.dest_id)
        })
        .collect();
    let troubles = state::check_baselines(publisher, &eligible).await?;
    eligible.retain(|outlet| !troubles.iter().any(|(id, _)| *id == outlet.dest_id));
    let mut outcome = publish_whole(publisher, &eligible).await?;
    outcome.troubles.extend(troubles);
    Ok(outcome)
}

async fn publish_whole(publisher: &Publisher<'_>, outlets: &[&Outlet<'_>]) -> Result<Published> {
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
    let not_published = |reason: &str| Published {
        reached: Vec::new(),
        troubles: outlets
            .iter()
            .map(|outlet| {
                (
                    outlet.dest_id,
                    format!("cannot publish the catalog at {}: {reason}", outlet.name),
                )
            })
            .collect(),
    };

    let seen = outlets.iter().map(|outlet| outlet.seen).max().unwrap_or(0);
    let allocated = publisher
        .recorder
        .call(move |catalog| catalog.next_generation(seen))
        .await?;
    let Some(generation) = allocated else {
        return Ok(not_published("no generation of the catalog is left"));
    };
    let directory = match publisher.make_directory().await {
        Ok(Some(directory)) => directory,
        Ok(None) => return Ok(not_published("no publication directory")),
        Err(err) => return Ok(not_published(&format!("{err:#}"))),
    };
    let sealed = match publisher.seal(&directory, generation).await {
        Ok(sealed) => sealed,
        Err(err) => return Ok(not_published(&format!("{err:#}"))),
    };
    let pending = PendingPublication {
        generation,
        catalog: sealed.digest(),
        latest_version,
        heads: Vec::new(),
    };
    let heads = outlets
        .iter()
        .map(|outlet| Ok((*outlet, publisher.head(&pending, outlet)?)))
        .collect::<Result<Vec<_>>>()?;
    let digests: Vec<(i64, [u8; 32])> = heads
        .iter()
        .map(|(outlet, bytes)| (outlet.dest_id, *blake3::hash(bytes).as_bytes()))
        .collect();
    let catalog = pending.catalog;
    // On record before it is kept: a kept catalog is always one that is on
    // record. One that cannot be kept is published all the same; what is
    // left pending of it is given up by the next command.
    let (keeping, kept) = (directory.clone(), sealed.clone());
    publisher
        .recorder
        .call(move |records| {
            records.record_publication(generation, catalog, latest_version, &digests)?;
            if let Err(err) = keeping.keep(generation, &kept) {
                warn!("{err:#}");
            }
            Ok(())
        })
        .await?;

    let mut outcome = Published::default();
    for (outlet, bytes) in heads {
        match publisher.put(outlet, generation, &sealed, bytes).await? {
            Some(trouble) => outcome.troubles.push((outlet.dest_id, trouble)),
            None => outcome.reached.push(outlet.dest_id),
        }
    }
    publisher.settle(Some(&directory)).await?;
    Ok(outcome)
}

impl Publisher<'_> {
    /// Open the publication directory, creating it under the backup lock.
    async fn make_directory(&self) -> Result<Option<PublicationDir>> {
        let (config, name) = (self.config_dir.to_path_buf(), self.name.to_owned());
        self.recorder
            .call(move |_| PublicationDir::open(&config, &name, true))
            .await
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

    /// Settle the publications that nothing waits for any more, and let go
    /// of every kept catalog in the publication directory (`directory`, when
    /// it was opened, or the one there is) that is not one of a pending
    /// publication: those settled now, and those that a command stopped
    /// before it let them go. A directory that cannot be used is left to a
    /// later command.
    async fn settle(&self, directory: Option<&PublicationDir>) -> Result<()> {
        let directory = match directory {
            Some(directory) => Some(directory.clone()),
            None => PublicationDir::open(self.config_dir, self.name, false).unwrap_or_else(|err| {
                warn!("{err:#}");
                None
            }),
        };
        self.recorder
            .call(move |catalog| {
                catalog.settle_publications()?;
                if let Some(directory) = directory {
                    let pending: HashSet<u64> = catalog
                        .pending_publications()?
                        .iter()
                        .map(|publication| publication.generation)
                        .collect();
                    directory.sweep(&pending);
                    sweep_paged(&directory, catalog);
                }
                Ok(())
            })
            .await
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
                 has its name there (it is left as it is; the next publication takes another \
                 name)",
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

/// The suffix of the name of a kept catalog: `{generation}.catalog`.
const KEPT_SUFFIX: &str = ".catalog";

/// What is kept of a publication that is pending.
enum Kept {
    /// Its sealed catalog, the one on record.
    Found(Spooled),
    /// Nothing that can be it: no file, something else than a file, or
    /// another catalog. The publication is given up.
    Lost,
    /// A file that could not be read: it may still be the catalog.
    Unread(anyhow::Error),
}

/// The publication directory of a backup: `.{name}.publish` in the
/// configuration directory, only its owner's. It keeps the sealed catalog of
/// each publication that is pending, as `{generation}.catalog`.
#[derive(Clone)]
struct PublicationDir {
    path: PathBuf,
}

impl PublicationDir {
    /// The publication directory of the backup `name`: a directory of its
    /// own, not a link, that only this user has. It is made if it is not
    /// there when `make`; otherwise there is none.
    fn open(config_dir: &Path, name: &str, make: bool) -> Result<Option<Self>> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        let path = publication_dir(config_dir, name);
        if make {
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
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if !make && err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(anyhow!("Cannot look at {}: {err}", escaped_path(&path)));
            }
        };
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
        Ok(Some(Self { path }))
    }

    fn file(&self, generation: u64) -> PathBuf {
        self.path.join(format!("{generation}{KEPT_SUFFIX}"))
    }

    /// Keep the sealed catalog `sealed` of the publication `generation`, on
    /// disk with its name. Like every change of the directory, it is made
    /// under the backup's lock (through [`Recorder::call`]).
    fn keep(&self, generation: u64, sealed: &Spooled) -> Result<()> {
        self.keep_file(&self.file(generation), sealed)
    }

    fn keep_file(&self, path: &Path, sealed: &Spooled) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;

        let kept = (|| -> io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            sealed.write_to(&mut file)?;
            file.flush()?;
            file.sync_all()
        })();
        kept.map_err(|err| {
            anyhow!(
                "Cannot keep the publication file {}: {err}",
                escaped_path(path)
            )
        })?;
        sync_directory(&self.path)
    }

    /// What is kept of `publication`.
    async fn kept(&self, publication: &PendingPublication, scratch: &Scratch) -> Kept {
        let (directory, scratch) = (self.clone(), scratch.clone());
        let (generation, digest) = (publication.generation, publication.catalog);
        tokio::task::spawn_blocking(move || directory.read_kept(generation, digest, &scratch))
            .await
            .unwrap_or_else(|err| Kept::Unread(err.into()))
    }

    fn read_kept(&self, generation: u64, digest: BlobDigest, scratch: &Scratch) -> Kept {
        use std::os::unix::fs::OpenOptionsExt;

        let path = self.file(generation);
        let unread = |err: io::Error| {
            Kept::Unread(anyhow!(
                "cannot read the sealed catalog {}: {err}",
                escaped_path(&path)
            ))
        };
        let mut file = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            // Not there, or a link: nothing that can be the catalog.
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ELOOP) =>
            {
                return Kept::Lost;
            }
            Err(err) => return unread(err),
        };
        match file.metadata() {
            Ok(metadata) if !metadata.is_file() => return Kept::Lost,
            Ok(metadata) if metadata.len() != digest.len => return Kept::Lost,
            Ok(_) => {}
            Err(err) => return unread(err),
        }
        let mut spool = scratch.spool();
        if let Err(err) = io::copy(&mut file, &mut spool) {
            return unread(err);
        }
        let kept = spool.finish();
        if kept.digest() == digest {
            Kept::Found(kept)
        } else {
            Kept::Lost
        }
    }

    /// Let the kept catalog of `generation` go, if it is there. What cannot
    /// be removed is left to a later command. Made under the backup's lock.
    fn remove(&self, generation: u64) {
        let removed = remove_file(&self.file(generation)).and_then(|()| sync_directory(&self.path));
        if let Err(err) = removed {
            warn!("{err:#}");
        }
    }

    /// Let go of every kept catalog that is not of a publication in
    /// `pending`. Anything else in the directory is left as it is. What
    /// cannot be removed is left to a later command. Made under the backup's
    /// lock.
    fn sweep(&self, pending: &HashSet<u64>) {
        let swept = (|| -> Result<()> {
            let mut removed = false;
            let cannot_list =
                |err: io::Error| anyhow!("Cannot list {}: {err}", escaped_path(&self.path));
            for entry in fs::read_dir(&self.path).map_err(cannot_list)? {
                let entry = entry.map_err(cannot_list)?;
                let Some(generation) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.strip_suffix(KEPT_SUFFIX))
                    .and_then(|number| number.parse::<u64>().ok())
                else {
                    continue;
                };
                if pending.contains(&generation) || entry.path() != self.file(generation) {
                    continue;
                }
                remove_file(&entry.path())?;
                removed = true;
            }
            if removed {
                sync_directory(&self.path)?;
            }
            Ok(())
        })();
        if let Err(err) = swept {
            warn!("{err:#}");
        }
    }
}

/// Clean up per-destination bytes after a configuration edit commits.
pub(super) fn cleanup_after_edit(config: &Path, name: &str, recorder: &Recorder) -> Result<()> {
    match PublicationDir::open(config, name, false) {
        Ok(Some(directory)) => recorder.call_inline(|catalog| {
            sweep_paged(&directory, catalog);
            Ok(())
        }),
        Ok(None) => Ok(()),
        Err(err) => {
            warn!("{err:#}");
            Ok(())
        }
    }
}

fn sweep_paged(directory: &PublicationDir, catalog: &SqliteCatalog) {
    if let Err(err) = state::sweep(directory, catalog) {
        warn!(
            "Cannot clean up publication files in {}: {err:#}",
            escaped_path(&directory.path)
        );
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
