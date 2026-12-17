//! Authenticate every destination before proving deletion rights under the writer lock.

use crate::{
    db::sqlite::{Destination, SqliteCatalog},
    engine::{destination, lock::CatalogLock, scratch::SCRATCH_PREFIX, wkey},
    storage::{
        BlobStore, DestinationKind, Namespace, ObjectKey, PackHash, Store,
        s3::{S3Store, open, target::S3Target},
        spool::Spooled,
    },
    utils::{format::escaped_path, hash::BlobDigest, tag::CatalogKey},
};
use anyhow::{Context, Result, ensure};
use rand::Rng;
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
    time::SystemTime,
};
use zeroize::Zeroizing;

pub(crate) async fn check(
    config: &Path,
    name: &str,
    admin: Option<&Path>,
    lock: Arc<CatalogLock>,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    lock.ensure_covers(config, name)?;
    let catalog = SqliteCatalog::open_to_read(&config.join(format!("{name}.db")))?;
    let destinations = catalog.destinations()?;
    let public = catalog.public_key()?;
    let namespace = Namespace::of(&public);
    let stores = open_stores(
        &destinations,
        |var| std::env::var_os(var),
        |dest| open_store(dest, &namespace, admin).map(|store| store.holding(lock.clone())),
    )?;
    let key = match wkey::load_keys(config, name, &public)? {
        Some(keys) => keys.catalog_key,
        None => wkey::derive_keys(name, &public, ask)?.catalog_key,
    };
    let stores = authenticate(&catalog, &destinations, stores, &key).await?;
    let staging = config.join(format!("{SCRATCH_PREFIX}prune-{name}"));
    for (dest, store) in destinations.iter().zip(&stores) {
        let ident = dest
            .ident
            .context("missing authenticated destination identity")?;
        prove_delete(store, &staging, ident)
            .await
            .with_context(|| format!("Cannot prove deletion at {}", dest.label()))?;
    }
    Ok(())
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
    destinations
        .iter()
        .map(|dest| open(dest).with_context(|| format!("Cannot open {}", dest.label())))
        .collect()
}

fn open_store(dest: &Destination, namespace: &Namespace, admin: Option<&Path>) -> Result<Store> {
    ensure!(
        dest.kind != DestinationKind::Detached,
        "the destination is detached"
    );
    ensure!(dest.ident.is_some(), "the destination is not enrolled");
    if dest.kind == DestinationKind::S3 {
        let admin = admin.context("S3 prune requires --s3-admin-config FILE")?;
        let parsed = S3Target::parse(&dest.target)?;
        return Ok(Store::S3(S3Store::for_prune(
            &parsed,
            namespace,
            &open::config_file(),
            admin,
        )?));
    }
    Store::open(dest.kind, &dest.target, namespace)?.context("the destination is detached")
}

async fn authenticate(
    catalog: &SqliteCatalog,
    destinations: &[Destination],
    stores: Vec<Store>,
    key: &CatalogKey,
) -> Result<Vec<Store>> {
    let mut pinned = Vec::with_capacity(stores.len());
    for (dest, store) in destinations.iter().zip(stores) {
        let (store, _) = destination::pin_and_fence(catalog, dest, &store, key)
            .await
            .with_context(|| format!("Cannot admit {}", dest.label()))?;
        pinned.push(store);
    }
    Ok(pinned)
}

const CANARY_LEN: usize = 16;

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
    legacy: bool,
    modified: SystemTime,
}

impl Canary {
    fn key(&self) -> ObjectKey {
        let len = CANARY_LEN as u64;
        if self.legacy {
            ObjectKey::Pack(PackHash::from_bytes(self.hash), len)
        } else {
            ObjectKey::PruneCanary(BlobDigest {
                hash: self.hash,
                len,
            })
        }
    }

    fn save(&self, journal: &Path, dir: &File, new: bool) -> Result<()> {
        let state = match self.state {
            State::Disk(flags) => flags,
            State::Creating => 8,
            State::Waiting => 9,
            State::Settled => 10,
        };
        let mut staged = tempfile::NamedTempFile::new_in(
            journal.parent().context("missing journal directory")?,
        )?;
        staged.write_all(&self.hash)?;
        staged.write_all(&[state | (u8::from(self.legacy) << 7)])?;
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

async fn prove_delete(store: &Store, staging: &Path, ident: [u8; 16]) -> Result<()> {
    if let Store::S3(s3) = store {
        s3.require_object_lock_off().await?;
    }
    let dir = private_staging(staging)?;
    let journal = staging.join(hex::encode(ident));
    let result = prove_journaled(store, &journal, &dir).await;
    let cleanup = remove_staging(staging);
    result.and(cleanup)
}

async fn prove_journaled(store: &Store, journal: &Path, dir: &File) -> Result<()> {
    if let Some(mut canary) = read_journal(journal, matches!(store, Store::S3(_)))? {
        if matches!(canary.state, State::Creating) {
            // A stopped process cannot tell when its last request was sent.
            // Start the window when the journal is first recovered.
            canary.state = State::Waiting;
            canary.modified = SystemTime::now();
            canary.save(journal, dir, false)?;
        }
        settle_canary(store, &canary, journal, dir, false).await?;
    }

    let mut bytes = [0; CANARY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    let blob = Spooled::of(bytes.to_vec());
    let hash = blob.digest().hash;
    let state = match store {
        Store::Local(disk) => State::Disk(disk.canary_directories(&hash)?),
        Store::S3(_) => State::Creating,
    };
    let mut canary = Canary {
        hash,
        state,
        legacy: false,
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
    let present = store.head(&key).await?.is_some();
    ensure!(!must_exist || present, "the created {key} is absent");
    if present {
        let bytes = store.get_whole(&key, CANARY_LEN as u64).await?;
        crate::storage::check_encoding(&key, &Spooled::of(bytes))?;
    }
    let versioned = match store {
        Store::S3(s3) => {
            if matches!(canary.state, State::Waiting) {
                s3.settle_canary_uploads(&key).await?;
            }
            remove_s3_canary(s3, &key, present)
                .await?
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
        if matches!(s3.head(key).await, Ok(None))
            && matches!(s3.canary_has_versions(key).await, Ok(true))
        {
            return Ok(true);
        }
        return Err(err);
    }
    s3.canary_has_versions(key).await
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
        metadata.is_file() && matches!(metadata.len(), 32 | 33),
        "invalid canary journal"
    );
    let mut file = file;
    let mut hash = [0; 32];
    file.read_exact(&mut hash)?;
    let (state, legacy) = if metadata.len() == 32 {
        (if s3 { State::Creating } else { State::Disk(0) }, true)
    } else {
        let mut tag = [0];
        file.read_exact(&mut tag)?;
        let [tag] = tag;
        let state = match (tag & 0x7f, s3) {
            (flags @ 0..=7, false) => State::Disk(flags),
            (8, true) => State::Creating,
            (9, true) => State::Waiting,
            (10, true) => State::Settled,
            _ => anyhow::bail!("invalid canary journal state"),
        };
        (state, tag & 0x80 != 0)
    };
    Ok(Some(Canary {
        hash,
        state,
        legacy,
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
