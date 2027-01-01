//! Authenticate every destination before proving deletion rights under the writer lock.

use crate::{
    db::sqlite::{Destination, SqliteCatalog},
    engine::{destination, lock::CatalogLock, prune::Outlet, scratch::PRUNE_JOURNAL_PREFIX},
    storage::{
        BlobStore, DestinationKind, Namespace, ObjectKey, Store,
        retention::Retention,
        s3::{
            S3Store,
            error::{Kind, S3Error},
            open as s3_open,
            target::S3Target,
        },
        spool::Spooled,
    },
    utils::{format::escaped_path, hash::BlobDigest},
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
    time::SystemTime,
};
#[cfg(test)]
use zeroize::Zeroizing;

pub(super) mod history;
pub(super) mod qualified;

pub(super) struct Admitted {
    pub(super) catalog: SqliteCatalog,
    pub(super) key: Arc<crate::format1::text::WriterCredential>,
    entries: Vec<(Destination, String, Store, Option<u64>)>,
    versioned: std::collections::BTreeSet<i64>,
    /// Destinations where a head, or a refused publication of copies found
    /// again, stops every deletion.
    pub(super) refused: Vec<Refused>,
}

pub(super) struct Refused {
    pub(super) id: i64,
    pub(super) label: String,
    pub(super) reason: String,
}

/// The refusals as one error, `None` without any.
pub(super) fn refusal(refused: &[Refused]) -> Option<anyhow::Error> {
    (!refused.is_empty()).then(|| {
        anyhow::anyhow!(
            "{}",
            refused
                .iter()
                .map(|at| format!("Cannot admit {}: {}", at.label, at.reason))
                .collect::<Vec<_>>()
                .join("\n")
        )
    })
}

impl Admitted {
    pub(super) async fn withdraw_given_up(&self, catalog: &SqliteCatalog) -> Result<()> {
        for d in catalog.given_up_heads()? {
            let Some((dest, _, store, _)) = self
                .entries
                .iter()
                .find(|(dest, ..)| dest.ident == Some(d.marker))
            else {
                continue;
            };
            if catalog
                .pending_delete(d.marker, "head", &d.key.to_string())?
                .is_none()
            {
                continue;
            }
            let site = Box::pin(super::line::admitted(dest, store, &self.key)).await?;
            let key = ObjectKey::Format1Head(d.key.into());
            if store.head(&key).await?.is_none() {
                if let Store::Local(disk) = store {
                    disk.sync_absent(&key).await?;
                    ensure!(
                        store.head(&key).await?.is_none(),
                        "Head returned at {}",
                        d.key
                    );
                }
            } else if let super::line::Exclusion::Restored(_) = Box::pin(super::line::exclusion(
                catalog,
                &d,
                dest,
                store,
                site.marker(),
                &self.key,
            ))
            .await?
            {
                // The head is back on the line. Keep its ordinary delete receipt.
                continue;
            }
            catalog.withdraw_head_deletes(&d)?;
        }
        Ok(())
    }

    // Check the whole set before even a disk canary. Report all refused
    // buckets together, including on the path with nothing to reclaim.
    async fn check_buckets(&mut self) -> Result<()> {
        let mut refused = Vec::new();
        for (dest, label, store, _) in &self.entries {
            if let Store::S3(s3) = store {
                match s3.versioned_prune(dest.retention).await {
                    Ok(true) => {
                        self.versioned.insert(dest.id);
                    }
                    Ok(false) => {}
                    Err(error) => refused.push(format!("Cannot prune {label}: {error:#}")),
                }
            }
        }
        ensure!(refused.is_empty(), "{}", refused.join("\n"));
        Ok(())
    }

    pub(super) async fn inspect(
        &mut self,
        base: &Path,
        clock: &crate::storage::retention::Clock,
    ) -> Result<Option<history::Gate>> {
        if self.versioned.is_empty() {
            return Ok(None);
        }
        let gate = history::Gate::inspect(self, base, clock).await?;
        for (dest, _, store, _) in &mut self.entries {
            ensure!(
                gate.binding(dest.id).is_some() == self.versioned.contains(&dest.id),
                "Delete mode changed at {}",
                dest.display_label()
            );
            if let (Store::S3(s3), Some(binding)) = (store, gate.binding(dest.id)) {
                s3.apply_prune_settings(binding, dest.retention, clock);
            }
        }
        Ok(Some(gate))
    }

    /// A publication can come before the canaries: it must send no key-only
    /// delete to a versioned bucket either.
    pub(super) fn note_versioned(&self, lock: &CatalogLock) {
        for (dest, _, store, _) in &self.entries {
            if let Store::S3(s3) = store
                && self.versioned.contains(&dest.id)
            {
                s3.note_versioned(&lock.create_proofs);
            }
        }
    }

    pub(super) fn outlets(&self) -> Result<Vec<Outlet<'_>>> {
        self.entries
            .iter()
            .map(|(dest, label, store, tip)| {
                Ok(Outlet {
                    dest_id: dest.id,
                    name: label,
                    store,
                    ident: dest.ident.context("missing authenticated marker")?,
                    seen: tip.unwrap_or(0),
                })
            })
            .collect()
    }

    pub(super) async fn prove_unversioned(&self, config: &Path, name: &str) -> Result<()> {
        let staging = staging(config, name);
        for (dest, _, store, _) in &self.entries {
            if self.versioned.contains(&dest.id) {
                continue;
            }
            let ident = dest
                .ident
                .context("missing authenticated destination identity")?;
            if let Err(error) = prove_delete(store, &staging, ident, dest.retention).await {
                // A known R2 lock excludes this site from dispatch, not
                // independent work elsewhere. All other errors still stop.
                if error.is::<LockedCanary>() {
                    continue;
                }
                return Err(
                    error.context(format!("Cannot prove deletion at {}", dest.display_label()))
                );
            }
        }
        Ok(())
    }

    /// Set these destinations aside: nothing is deleted there any more.
    pub(super) fn refuse(&mut self, troubles: super::Troubles) -> Result<()> {
        for (id, reason) in troubles {
            if let Some(at) = self.entries.iter().position(|(dest, ..)| dest.id == id) {
                let (_, label, ..) = self.entries.remove(at);
                self.refused.push(Refused { id, label, reason });
            }
        }
        match refusal(&self.refused) {
            Some(error) if self.entries.is_empty() => Err(error),
            _ => Ok(()),
        }
    }

    pub(super) async fn refresh_after_publication(&mut self) -> Result<()> {
        let updated = self.catalog.destinations()?;
        ensure!(
            updated.len() == self.entries.len() + self.refused.len(),
            "Configured destinations changed"
        );
        for (dest, _, _, tip) in &mut self.entries {
            let current = updated
                .iter()
                .find(|d| {
                    d.id == dest.id
                        && d.ident == dest.ident
                        && d.target == dest.target
                        && d.kind == dest.kind
                        && d.retention == dest.retention
                })
                .context("Prune destination changed")?;
            *dest = current.clone();
            *tip = dest.heads.floor.map(|(g, _)| g);
        }
        self.recheck().await
    }
    pub(super) async fn recheck(&self) -> Result<()> {
        for (dest, _, store, _) in &self.entries {
            super::line::preflight(&self.catalog, dest, store, &self.key).await?;
        }
        for (dest, label, store, _) in &self.entries {
            if let Store::S3(s3) = store {
                ensure!(
                    s3.versioned_prune(dest.retention).await? == self.versioned.contains(&dest.id),
                    "Delete mode changed at {label}"
                );
            }
        }
        Ok(())
    }

    #[cfg(test)]
    async fn prove(&mut self, config: &Path, name: &str) -> Result<()> {
        self.prove_unversioned(config, name).await?;
        self.recheck().await
    }

    pub(super) fn open_for_prune(&self) -> Result<SqliteCatalog> {
        let catalog = SqliteCatalog::open(self.catalog.db_path())?;
        crate::db::sqlite::pack_reads::ingest(catalog.db_path());
        Ok(catalog)
    }
}

pub(super) fn staging(config: &Path, name: &str) -> std::path::PathBuf {
    config.join(format!("{PRUNE_JOURNAL_PREFIX}{name}"))
}

#[cfg(test)]
async fn check(
    config: &Path,
    name: &str,
    admin: Option<&Path>,
    lock: Arc<CatalogLock>,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let _ = ask;
    open(config, name, admin, lock)
        .await?
        .prove(config, name)
        .await
}

pub(super) fn configure_admin(lock: &CatalogLock, admin: Option<&Path>) -> Result<()> {
    if let Some(admin) = admin {
        let admin = std::path::absolute(admin)?;
        ensure!(
            *lock.s3_admin.get_or_init(|| admin.clone()) == admin,
            "One command cannot use two S3 admin configurations"
        );
    }
    Ok(())
}

pub(super) async fn open(
    config: &Path,
    name: &str,
    admin: Option<&Path>,
    lock: Arc<CatalogLock>,
) -> Result<Admitted> {
    lock.ensure_covers(config, name)?;
    configure_admin(&lock, admin)?;
    let catalog = lock.read_catalog()?;
    let destinations = catalog.destinations()?;
    let key = Arc::new(catalog.prune_writer()?);
    let namespace = Namespace::format1(key.backup());
    let owner = rustix::fs::stat(catalog.db_path())?.st_uid;
    let stores = open_stores(
        &destinations,
        |var| std::env::var_os(var),
        |dest| {
            open_store(dest, &namespace, admin)
                .map(|store| store.for_owner(owner).holding(lock.clone()))
        },
    )?;
    let mut entries = Vec::with_capacity(stores.len());
    let mut refused = Vec::new();
    for (dest, store) in destinations.into_iter().zip(stores) {
        let label = dest.label();
        let store = match super::line::preflight(&catalog, &dest, &store, &key).await {
            Ok(store) => store,
            Err(error) if error.is::<super::line::StopsHere>() => {
                refused.push(Refused {
                    id: dest.id,
                    label,
                    reason: format!("{error:#}"),
                });
                continue;
            }
            Err(error) => {
                return Err(error.context(format!("Cannot admit {}", dest.display_label())));
            }
        };
        let seen = dest.heads.floor.map(|(generation, _)| generation);
        entries.push((dest, label, store, seen));
    }
    if entries.is_empty()
        && let Some(error) = refusal(&refused)
    {
        return Err(error);
    }
    let mut admitted = Admitted {
        catalog,
        key,
        entries,
        versioned: std::collections::BTreeSet::new(),
        refused,
    };
    admitted.check_buckets().await?;
    Ok(admitted)
}

fn open_stores(
    destinations: &[Destination],
    lookup: impl Fn(&str) -> Option<OsString>,
    mut open: impl FnMut(&Destination) -> Result<Store>,
) -> Result<Vec<Store>> {
    ensure!(
        !destinations.is_empty(),
        "Prune requires a configured destination"
    );
    check_environment(destinations, lookup)?;
    destinations
        .iter()
        .map(|dest| open(dest).with_context(|| format!("Cannot open {}", dest.display_label())))
        .collect()
}

pub(super) fn check_environment(
    destinations: &[Destination],
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<()> {
    if destinations
        .iter()
        .any(|dest| dest.kind == DestinationKind::S3)
    {
        for var in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
            ensure!(
                lookup(var).is_none(),
                "Unset {var} before pruning an S3 destination"
            );
        }
    }
    Ok(())
}

pub(super) fn open_store(
    dest: &Destination,
    namespace: &Namespace,
    admin: Option<&Path>,
) -> Result<Store> {
    ensure!(
        dest.kind != DestinationKind::Detached,
        "the destination is detached"
    );
    ensure!(dest.ident.is_some(), "the destination is not enrolled");
    if dest.kind == DestinationKind::S3 {
        let parsed = S3Target::parse(&dest.target)?;
        return Ok(Store::S3(S3Store::for_prune(
            &parsed,
            namespace,
            &s3_open::config_file(),
            admin,
        )?));
    }
    Store::open(dest.kind, &dest.target, namespace)?.context("the destination is detached")
}

const CANARY_LEN: usize = 16;

#[derive(Debug)]
struct LockedCanary(String);

impl std::fmt::Display for LockedCanary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LockedCanary {}

#[derive(Clone, Copy, Debug)]
enum State {
    Disk(u8),
    Creating,
    Waiting,
    Settled,
}

struct Canary {
    hash: [u8; 32],
    state: State,
    r2: bool,
    modified: SystemTime,
}

impl Canary {
    fn key(&self) -> ObjectKey {
        ObjectKey::PruneCanary(BlobDigest {
            hash: self.hash,
            len: CANARY_LEN as u64,
        })
    }

    fn save(&self, journal: &Path, dir: &File, new: bool) -> Result<()> {
        let state = match self.state {
            State::Disk(flags) => flags,
            State::Creating => 8,
            State::Waiting => 9,
            State::Settled => 10,
        };
        // Tags 8..=10 name a canary under packs/. Never silently
        // reinterpret a stopped proof as absence at the new R2 name.
        let state = if self.r2 { state + 3 } else { state };
        let mut staged = tempfile::NamedTempFile::new_in(
            journal.parent().context("missing journal directory")?,
        )?;
        staged.write_all(&self.hash)?;
        staged.write_all(&[state])?;
        staged.as_file().sync_all()?;
        if new {
            staged.persist_noclobber(journal).map_err(|err| err.error)?;
        } else {
            staged.persist(journal).map_err(|err| err.error)?;
        }
        rustix::fs::fsync(dir)?;
        Ok(())
    }

    fn finish(journal: &Path, dir: &File, versioned_name: Option<String>) -> Result<()> {
        fs::remove_file(journal)?;
        rustix::fs::fsync(dir)?;
        if let Some(name) = versioned_name {
            anyhow::bail!(
                "S3 bucket versioning prevents pruning. Use ListObjectVersions with prefix {name} \
                 and delete the canary's noncurrent versions and delete markers by version ID"
            );
        }
        Ok(())
    }
}

async fn prove_delete(
    store: &Store,
    staging: &Path,
    ident: [u8; 16],
    retention: Option<Retention>,
) -> Result<()> {
    if let Store::S3(s3) = store {
        s3.check_prune_bucket(retention).await?;
    }
    let dir = private_staging(staging)?;
    let journal = staging.join(hex::encode(ident));
    let result = prove_journaled(store, &journal, &dir).await;
    let cleanup = remove_staging(staging);
    result.and(cleanup)
}

async fn prove_journaled(store: &Store, journal: &Path, dir: &File) -> Result<()> {
    let r2 = matches!(store, Store::S3(s3) if s3.prunes_r2());
    if let Some(mut canary) = read_journal(journal, matches!(store, Store::S3(_)))? {
        ensure!(
            canary.r2 == r2,
            "incompatible canary journal: the temporary location changed; inspect {} before retrying",
            escaped_path(journal)
        );
        if matches!(canary.state, State::Creating) {
            // A stopped process cannot tell when its last request was sent.
            // Start the window when the journal is first recovered.
            canary.state = State::Waiting;
            canary.modified = SystemTime::now();
            canary.save(journal, dir, false)?;
        }
        settle_canary(store, &canary, journal, dir, false).await?;
    }

    let bytes: [u8; CANARY_LEN] = crate::format1::random::canary()?.as_bytes().try_into()?;
    let blob = Spooled::of(bytes.to_vec());
    let hash = blob.digest().hash;
    let state = match store {
        Store::Local(disk) => State::Disk(disk.canary_directories(&hash)?),
        Store::S3(_) => State::Creating,
    };
    let mut canary = Canary {
        hash,
        state,
        r2,
        modified: SystemTime::now(),
    };
    let key = canary.key();
    ensure!(
        store.head(&key).await?.is_none(),
        "the canary key is already in use"
    );
    canary.save(journal, dir, true)?;

    let proof = if let Store::S3(s3) = store {
        let mut uncertain = false;
        let result = s3.prove_canary_create(&key, &blob, &mut uncertain).await;
        canary.state = if uncertain {
            State::Waiting
        } else {
            State::Settled
        };
        canary.modified = SystemTime::now();
        canary.save(journal, dir, false)?;
        if let Some(reason) = s3.canary_lock() {
            // Unlike an admission probe, a locked canary proves no delete.
            anyhow::bail!(LockedCanary(reason.to_owned()));
        }
        result
    } else {
        store.create_spooled(&key, &blob).await
    };
    let cleanup = settle_canary(store, &canary, journal, dir, proof.is_ok()).await;
    cleanup.and(proof)
}

async fn settle_canary(
    store: &Store,
    canary: &Canary,
    journal: &Path,
    dir: &File,
    must_exist: bool,
) -> Result<()> {
    let ready = !matches!(canary.state, State::Waiting)
        || canary.modified.elapsed().unwrap_or_default() >= destination::STAGING_IDLE;
    let key = canary.key();
    // If HEAD misses an S3 canary, confirm it with the bounded absence listing.
    let present = store.head(&key).await?.is_some();
    ensure!(!must_exist || present, "the created {key} is absent");
    if present {
        let bytes = store.get_whole(&key, CANARY_LEN as u64).await?;
        crate::storage::check_encoding(&key, &Spooled::of(bytes))?;
    }
    let versioned = match store {
        Store::S3(s3) => {
            let refusal = |error: anyhow::Error| match s3.canary_lock() {
                Some(reason) => error.context(LockedCanary(reason.to_owned())),
                None => error,
            };
            // A conclusive R2 refusal can still leave an upload whose
            // abort was locked. It needs no late-write waiting window.
            if matches!(canary.state, State::Waiting) || (canary.r2 && !must_exist) {
                s3.settle_canary_uploads(&key).await.map_err(refusal)?;
            }
            remove_s3_canary(s3, &key, present)
                .await
                .map_err(refusal)?
                .then(|| s3.name(&key))
        }
        Store::Local(disk) => {
            // Also sync the parent when settling a stopped unlink.
            disk.delete_batch(std::slice::from_ref(&key)).await?;
            if let State::Disk(created) = canary.state {
                disk.clean_canary_directories(&canary.hash, created)?;
            }
            None
        }
    };
    ensure!(
        ready,
        "a create for {key} may still arrive. Retry prune after the 24-hour staging window"
    );
    Canary::finish(journal, dir, versioned)
}

async fn remove_s3_canary(s3: &S3Store, key: &ObjectKey, present: bool) -> Result<bool> {
    if present && let Err(err) = s3.delete_batch(std::slice::from_ref(key)).await {
        // A versioned delete can be refused by the acknowledgment check.
        // Confirm both current absence and remnants before clearing its journal.
        if !s3.prunes_r2()
            && err
                .downcast_ref::<S3Error>()
                .is_some_and(|err| err.kind == Kind::VersionedDelete)
            && matches!(s3.head(key).await, Ok(None))
        {
            return if s3.canary_has_versions(key).await? {
                Ok(true)
            } else {
                Err(err)
            };
        }
        return Err(err);
    }
    if s3.prunes_r2() {
        // The checked listing proves current absence. R2 has no S3
        // version history; never infer that from a failed history read.
        Ok(false)
    } else {
        s3.canary_has_versions(key).await
    }
}

fn private_staging(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let parent = path.parent().context("missing prune staging parent")?;
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.into()),
    }
    let dir = File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    ensure!(
        dir.metadata()?.mode().trailing_zeros() >= 6,
        "prune staging {} must be private",
        escaped_path(path)
    );
    // Sync even on retry if the previous process stopped after mkdir.
    rustix::fs::fsync(File::open(parent)?)?;
    Ok(dir)
}

fn read_journal(path: &Path, s3: bool) -> Result<Option<Canary>> {
    use rustix::{
        fs::{Mode, OFlags, open},
        io::Errno,
    };
    let file = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == 33,
        "invalid canary journal"
    );
    let mut file = file;
    let mut hash = [0; 32];
    file.read_exact(&mut hash)?;
    let mut tag = [0];
    file.read_exact(&mut tag)?;
    let [tag] = tag;
    let r2 = (11..=13).contains(&tag);
    let tag = if r2 { tag - 3 } else { tag };
    let state = match (tag, s3) {
        (flags @ 0..=7, false) => State::Disk(flags),
        (8, true) => State::Creating,
        (9, true) => State::Waiting,
        (10, true) => State::Settled,
        _ => anyhow::bail!("invalid canary journal state"),
    };
    Ok(Some(Canary {
        hash,
        state,
        r2,
        modified: metadata.modified()?,
    }))
}

fn remove_staging(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => rustix::fs::fsync(File::open(
            path.parent().context("missing prune staging parent")?,
        )?)?,
        Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
