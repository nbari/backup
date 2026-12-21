//! Publish a checked SQLite image by page and resume from kept ciphertext.

use crate::{
    db::sqlite::SqliteCatalog,
    engine::{catalog_pages::slot::Slot, write::Recorder},
    storage::{Store, spool::Scratch},
    utils::{format::escaped_path, tag::CatalogKey},
};
use anyhow::{Result, anyhow};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::warn;
use x25519_dalek::PublicKey;

mod paged;
mod state;

pub(crate) use paged::publish;
pub(crate) use state::preview_closure;

#[cfg(test)]
pub(in crate::engine) mod tests;
#[cfg(test)]
pub(in crate::engine) use paged::testing as paged_testing;

pub(in crate::engine) use state::visit_closure_objects;
pub(super) use state::{
    Evidence, credited_closure, pending_state_evidence, withdraw_publication_credit,
};

/// A destination that a publication can go to: admitted for the command,
/// its store held to the namespace that was admitted.
#[derive(Clone, Copy)]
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

/// Reconcile pending publications and remove local bytes that are no longer needed.
///
/// # Errors
/// Returns an error if the catalog cannot be read or written.
pub(crate) async fn resume(publisher: &Publisher<'_>, outlets: &[Outlet<'_>]) -> Result<Troubles> {
    let troubles = paged::resume(publisher, outlets).await?;
    publisher.settle(None, outlets).await?;
    Ok(troubles)
}

impl Publisher<'_> {
    /// What a publication is sealed to, as the catalog has it now: the
    /// active recipients, the founding one first, and the slots its heads
    /// carry, in their order. Read once, when an attempt is made: its head is
    /// encoded then and kept, and a resume sends those bytes, so a change of
    /// the recipients afterwards does not change what the attempt sends (and
    /// that change gives up every pending attempt in the transaction that
    /// makes it).
    async fn sealed_to(&self) -> Result<(Vec<PublicKey>, Vec<Slot>)> {
        let (keys, slots) = self
            .recorder
            .call(SqliteCatalog::publication_recipients)
            .await?;
        Ok((keys, slots.into_iter().map(Slot).collect()))
    }

    async fn make_directory(&self) -> Result<Option<PublicationDir>> {
        let (config, name) = (self.config_dir.to_path_buf(), self.name.to_owned());
        self.recorder
            .call(move |_| PublicationDir::open(&config, &name, true))
            .await
    }

    async fn settle(
        &self,
        directory: Option<&PublicationDir>,
        outlets: &[Outlet<'_>],
    ) -> Result<()> {
        // Only an opened store can distinguish R2 from other S3 targets.
        let ordinary: Vec<_> = outlets
            .iter()
            .filter_map(|at| {
                matches!(at.store, Store::S3(s3) if !s3.prunes_r2()).then_some(at.dest_id)
            })
            .collect();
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
                    sweep(&directory, catalog, &ordinary);
                }
                Ok(())
            })
            .await
    }
}

/// The publication directory of a backup: `.{name}.publish` in the
/// configuration directory, only its owner's. It keeps pending ciphertext and the
/// state of pending and credited publications.
#[derive(Clone)]
struct PublicationDir {
    path: PathBuf,
}

impl PublicationDir {
    /// The publication directory of the backup `name`: a directory of its
    /// own, not a link, that only its owner has. It is made if it is not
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
        if metadata.is_dir() {
            let owner = super::ownership::catalog_uid(config_dir, name)?;
            super::ownership::check_owner(&path, metadata.uid(), owner)?;
        }
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(anyhow!(
                "{} is not a publication directory of this backup (a private directory \
                 of the catalog's owner)",
                escaped_path(&path)
            ));
        }
        Ok(Some(Self { path }))
    }
}

fn open_kept_file(path: &Path) -> io::Result<Option<(fs::File, u64)>> {
    use std::os::unix::fs::OpenOptionsExt;

    let is_file = || match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    };
    if !is_file()? {
        return Ok(None);
    }
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            let metadata = file.metadata()?;
            Ok(metadata.is_file().then_some((file, metadata.len())))
        }
        // The name can have changed since the first look.
        Err(err) if is_file().unwrap_or(true) => {
            use std::os::unix::fs::MetadataExt;
            if err.kind() == io::ErrorKind::PermissionDenied
                && let Some(parent) = path.parent()
                && let (Ok(file), Ok(dir)) = (path.symlink_metadata(), parent.symlink_metadata())
                && let Err(advice) = super::ownership::check_owner(path, file.uid(), dir.uid())
            {
                return Err(io::Error::new(err.kind(), advice));
            }
            Err(err)
        }
        Err(_) => Ok(None),
    }
}

/// Clean up per-destination bytes after a configuration edit commits.
pub(super) fn cleanup_after_edit(config: &Path, name: &str, recorder: &Recorder) -> Result<()> {
    match PublicationDir::open(config, name, false) {
        Ok(Some(directory)) => recorder.call_inline(|catalog| {
            sweep(&directory, catalog, &[]);
            Ok(())
        }),
        Ok(None) => Ok(()),
        Err(err) => {
            warn!("{err:#}");
            Ok(())
        }
    }
}

fn sweep(directory: &PublicationDir, catalog: &SqliteCatalog, ordinary: &[i64]) {
    if let Err(err) = state::sweep(directory, catalog, ordinary) {
        warn!(
            "Cannot clean up publication files in {}: {err:#}",
            escaped_path(&directory.path)
        );
    }
}

pub(super) use state::release_old_states;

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
