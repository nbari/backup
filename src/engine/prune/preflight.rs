//! Authenticate every destination before proving deletion rights under the writer lock.

use crate::{
    db::sqlite::{Destination, SqliteCatalog},
    engine::{destination, lock::CatalogLock, scratch::SCRATCH_PREFIX, wkey},
    storage::{
        BlobStore, DestinationKind, Namespace, ObjectKey, PackHash, Store,
        s3::{S3Store, open, target::S3Target},
        spool::Spooled,
    },
    utils::{format::escaped_path, tag::CatalogKey},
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
    remove_staging(&staging)?;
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

// A real pack has a 16-byte salt before any encoding. These bytes cannot
// hold an encoding, and repair only looks for packs with catalog maps.
const CANARY_LEN: usize = 16;

async fn prove_delete(store: &Store, staging: &Path, ident: [u8; 16]) -> Result<()> {
    if let Store::S3(s3) = store {
        s3.require_object_lock_off().await?;
    }
    store.prove_create_only().await?;
    let dir = private_staging(staging)?;
    let journal = staging.join(hex::encode(ident));

    if let Some(hash) = read_journal(&journal)? {
        let key = ObjectKey::Pack(hash, CANARY_LEN as u64);
        remove_canary(store, &key).await?;
        fs::remove_file(&journal)?;
        rustix::fs::fsync(&dir)?;
    }

    let mut bytes = [0; CANARY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    let blob = Spooled::of(bytes.to_vec());
    let hash = PackHash::from_bytes(blob.digest().hash);
    let key = ObjectKey::Pack(hash, blob.digest().len);
    ensure!(
        store.head(&key).await?.is_none(),
        "the canary key is already in use"
    );

    let mut staged = tempfile::NamedTempFile::new_in(staging)?;
    staged.write_all(&blob.digest().hash)?;
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(&journal)
        .map_err(|err| err.error)?;
    rustix::fs::fsync(&dir)?;

    store.create_spooled(&key, &blob).await?;
    check_canary(store, &key).await?;
    delete_canary(store, &key).await?;
    fs::remove_file(&journal)?;
    rustix::fs::fsync(&dir)?;
    Ok(())
}

async fn check_canary(store: &Store, key: &ObjectKey) -> Result<()> {
    let bytes = store.get_whole(key, CANARY_LEN as u64).await?;
    crate::storage::check_encoding(key, &Spooled::of(bytes))
}

async fn remove_canary(store: &Store, key: &ObjectKey) -> Result<()> {
    if store.head(key).await?.is_some() {
        check_canary(store, key).await?;
    } else if let Store::S3(s3) = store {
        // Avoid creating a delete marker for a stopped attempt without a
        // currently visible object.
        return s3.require_no_versions(key).await;
    }
    delete_canary(store, key).await
}

async fn delete_canary(store: &Store, key: &ObjectKey) -> Result<()> {
    store.delete_batch(std::slice::from_ref(key)).await?;
    if let Store::S3(s3) = store {
        s3.require_no_versions(key).await?;
    }
    Ok(())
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

fn read_journal(path: &Path) -> Result<Option<PackHash>> {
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
        metadata.is_file() && metadata.len() == 32,
        "invalid canary journal"
    );
    let mut hash = [0; 32];
    file.take(32).read_exact(&mut hash)?;
    Ok(Some(PackHash::from_bytes(hash)))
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
