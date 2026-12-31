//! Cache of the keys that routine commands need (`{name}.wkey`).
//!
//! `run` (e.g. from `cron`) and `verify --repair` need the naming key, which
//! keys the BLAKE3 content ids, and the catalog key authenticates the catalogs
//! of the backup. Both are derived from the recovery phrase
//! ([`backup_keys`]), which is never kept, so they are cached here, readable by
//! the owner only, and nothing needs the phrase on every invocation. The file
//! holds **only** these two keys: never the private key or the phrase. It is
//! never uploaded and a run leaves it out of its sources (see
//! [`is_key_cache_name`]). Deleting it forces one prompt for the phrase on the
//! next run, which checks the phrase against the catalog's public key before it
//! writes the cache again.
//!
//! The file is the standard base64 (padded) of `2 ‖ naming key ‖ catalog key ‖
//! check`, the check being BLAKE3 in key-derivation mode over the backup's
//! public key and the two keys: a cache of another backup, or a damaged one,
//! is refused instead of naming content with keys the phrase does not give.
//!
//! [`backup_keys`]: crate::utils::crypto::backup_keys

use crate::utils::{crypto::Identity, format::escaped_path, hash::open_plain, tag::CatalogKey};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose};
use std::{
    ffi::OsStr,
    io::{ErrorKind, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

/// The layout of the cache.
const CACHE_VERSION: u8 = 2;
/// The context of the check (BLAKE3 key derivation).
const CHECK_CONTEXT: &str = "backup 2026-12-07 key cache check v2";
/// The longest file taken for a cache: a whole one is 133 bytes.
const CACHE_READ_MAX: usize = 1024;

/// The keys in the cache.
pub struct CachedKeys {
    /// Keys the content ids.
    pub naming_key: Zeroizing<[u8; 32]>,
    /// Authenticates the catalogs of the backup.
    pub catalog_key: CatalogKey,
}

/// Refuse a backup name that could lead out of the configuration directory:
/// the files of the cache are named after it. Only ASCII alphanumerics and
/// underscores are taken (the CLI also refuses a lone underscore).
fn check_name(name: &str) -> Result<()> {
    if !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Ok(())
    } else {
        Err(anyhow!("Invalid backup name: {}", name.escape_debug()))
    }
}

#[must_use]
pub fn wkey_path(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join(format!("{name}.wkey"))
}

/// The file the cache is written to before it is renamed into place. One per
/// backup, used under its lock; its name ends in `.wkey` too, so a run leaves
/// it out of its sources.
fn new_cache_path(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join(format!(".{name}.tmp.wkey"))
}

/// Whether a file of this name, in the configuration directory, is a key
/// cache or one being written: these are what a run leaves out of its sources.
#[must_use]
pub fn is_key_cache_name(name: &OsStr) -> bool {
    name.as_bytes().ends_with(b".wkey")
}

/// Names reserved for key files directly in the configuration directory.
pub(super) fn is_local_key_name(name: &OsStr) -> bool {
    is_key_cache_name(name) || name.as_bytes().ends_with(b".writer")
}

/// Read only the writer prefix, reusing any bytes already read by the walk.
pub(super) fn source_prefix(mut input: impl Read, prefix: &mut Vec<u8>) -> std::io::Result<bool> {
    let writer = crate::format1::text::WRITER_PREFIX.as_bytes();
    if prefix.len() < writer.len() {
        let remaining = (writer.len() - prefix.len()) as u64;
        input.by_ref().take(remaining).read_to_end(prefix)?;
    }
    Ok(prefix.starts_with(writer))
}

fn check(public_key: &PublicKey, naming_key: &[u8; 32], catalog_key: &[u8; 32]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new_derive_key(CHECK_CONTEXT);
    hasher.update(public_key.as_bytes());
    hasher.update(naming_key);
    hasher.update(catalog_key);
    hasher.finalize()
}

/// A failed read alone establishes neither of these.
#[derive(Debug)]
pub(super) enum CacheRefusal {
    Invalid(String),
    Private(String),
}

impl std::fmt::Display for CacheRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) | Self::Private(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for CacheRefusal {}

/// Load the cached keys of a backup whose public key is `public_key`.
///
/// Only a cache that is not there is `None`. The cache is a regular file on
/// which only its owner has any permission: a link, or a file with any group
/// or other permission bit set, is refused (and not followed or read).
///
/// # Errors
/// Returns an error if the cache cannot be read, if it is not a regular file
/// with permissions for its owner only, or if it is damaged or belongs to
/// another backup.
pub fn load_keys(
    config_dir: &Path,
    name: &str,
    public_key: &PublicKey,
) -> Result<Option<CachedKeys>> {
    check_name(name)?;
    let path = wkey_path(config_dir, name);
    let cannot_read = |err: std::io::Error| -> anyhow::Error {
        let why = || format!("Cannot read the key cache {}: {err}", escaped_path(&path));
        if err.kind() == ErrorKind::PermissionDenied
            && let Ok(owner) = super::ownership::catalog_uid(config_dir, name)
        {
            let caller = rustix::process::geteuid().as_raw();
            if let Ok(meta) = path.symlink_metadata()
                && meta.is_file()
                && (meta.uid() != owner || caller == owner)
            {
                let advice = crate::utils::stat::owner_advice(&path, meta.uid(), Some(owner));
                return anyhow!("Cannot read the key cache: {err}. {advice}");
            }
            if caller != owner {
                return CacheRefusal::Private(why()).into();
            }
        }
        anyhow!(why())
    };
    let file = match open_plain(&path) {
        Ok(Some(file)) => file,
        Ok(None) => {
            return Err(CacheRefusal::Invalid(format!(
                "Cannot read the key cache {}: it is not a regular file",
                escaped_path(&path)
            ))
            .into());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(cannot_read(err)),
    };
    let metadata = file.metadata().map_err(cannot_read)?;
    super::ownership::check_owner(
        &path,
        metadata.uid(),
        super::ownership::catalog_uid(config_dir, name)?,
    )?;
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(CacheRefusal::Invalid(format!(
            "The key cache {} has group or other permissions set (mode {:o}); only its owner \
             may have permissions on it. Remove it, and the next run asks for the recovery \
             phrase of \"{name}\" and writes it again.",
            escaped_path(&path),
            mode & 0o7777
        ))
        .into());
    }
    // One byte more than a cache may have is read, to tell a longer file.
    let mut encoded = Zeroizing::new(Vec::with_capacity(CACHE_READ_MAX + 1));
    file.take(CACHE_READ_MAX as u64 + 1)
        .read_to_end(&mut encoded)
        .map_err(cannot_read)?;

    let refused = || {
        anyhow::Error::new(CacheRefusal::Invalid(format!(
            "The key cache {} is damaged or belongs to another backup. Remove it: the next \
             run asks for the recovery phrase of \"{name}\" and writes it again.",
            escaped_path(&path)
        )))
    };

    if encoded.len() > CACHE_READ_MAX {
        return Err(refused());
    }
    let decoded = Zeroizing::new(
        general_purpose::STANDARD
            .decode(encoded.trim_ascii())
            .map_err(|_| refused())?,
    );
    let (&version, rest) = decoded.split_first().ok_or_else(refused)?;
    let (naming_key, rest) = rest.split_first_chunk::<32>().ok_or_else(refused)?;
    let (catalog_key, rest) = rest.split_first_chunk::<32>().ok_or_else(refused)?;
    let given: [u8; 32] = rest.try_into().map_err(|_| refused())?;
    // `blake3::Hash` compares in constant time.
    if version != CACHE_VERSION
        || check(public_key, naming_key, catalog_key) != blake3::Hash::from_bytes(given)
    {
        return Err(refused());
    }

    Ok(Some(CachedKeys {
        naming_key: Zeroizing::new(*naming_key),
        catalog_key: CatalogKey::from(Zeroizing::new(*catalog_key)),
    }))
}

/// Write the key cache of a backup whose public key is `public_key`, readable
/// by the owner only. Called under the backup's lock.
///
/// The cache is written to a new file next to it, synced, and renamed over it,
/// so a cache that is there is whole: a write that is stopped leaves the old
/// one, or none, and the new file, which the next write, or
/// [`remove_leftover`], removes.
///
/// # Errors
/// Returns an error if the cache cannot be written.
pub fn write_keys(
    config_dir: &Path,
    name: &str,
    public_key: &PublicKey,
    naming_key: &[u8; 32],
    catalog_key: &CatalogKey,
) -> Result<()> {
    check_name(name)?;
    super::ownership::writer(config_dir, name)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(1 + 32 * 3));
    bytes.push(CACHE_VERSION);
    bytes.extend_from_slice(naming_key);
    bytes.extend_from_slice(catalog_key.as_bytes());
    bytes.extend_from_slice(check(public_key, naming_key, catalog_key.as_bytes()).as_bytes());
    let encoded = Zeroizing::new(general_purpose::STANDARD.encode(bytes.as_slice()));

    let path = wkey_path(config_dir, name);
    let trouble = |err: std::io::Error| {
        anyhow::Error::new(err).context(format!(
            "Cannot write the key cache {}",
            escaped_path(&path)
        ))
    };
    let tmp = new_cache_path(config_dir, name);
    remove_leftover(config_dir, name)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(trouble)?;
    let written = file
        .write_all(encoded.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, &path));
    drop(file);
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(trouble(err));
    }
    std::fs::File::open(config_dir)
        .and_then(|directory| directory.sync_all())
        .map_err(trouble)
}

/// Remove the file a write of the cache that was stopped left (it may hold
/// the keys). Called under the backup's lock.
///
/// # Errors
/// Returns an error if the file is there and cannot be removed.
fn remove_leftover(config_dir: &Path, name: &str) -> Result<()> {
    check_name(name)?;
    let tmp = new_cache_path(config_dir, name);
    match tmp.symlink_metadata() {
        Ok(file) => {
            super::ownership::check_owner(&tmp, file.uid(), rustix::process::geteuid().as_raw())?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    match std::fs::remove_file(&tmp) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            Err(anyhow::Error::new(err).context(format!(
                "Cannot remove {}, left by a write of the key cache",
                escaped_path(&tmp)
            )))
        }
        _ => Ok(()),
    }
}

/// The keys of a backup that a command which writes works with, unlocked:
/// from the cache, or from the recovery phrase.
#[derive(Clone)]
pub struct Keys {
    /// Keys the content ids.
    pub naming_key: crate::engine::run::NamingKey,
    /// Authenticates the catalogs, the heads and the markers of the backup.
    pub catalog_key: std::sync::Arc<CatalogKey>,
}

impl From<CachedKeys> for Keys {
    fn from(keys: CachedKeys) -> Self {
        Self {
            naming_key: std::sync::Arc::new(keys.naming_key),
            catalog_key: std::sync::Arc::new(keys.catalog_key),
        }
    }
}

/// The keys of the backup `name`, from its cache, or from the phrase that
/// `ask` gives when there is no cache: the founding phrase, or that of any
/// active recipient. The phrase is taken only if the recipient it names is
/// one of this backup, and then the keys it gives are cached, bound to the
/// backup's public key. A cache that is damaged, of another backup, or that
/// others can read is an error, not a miss. Called under the backup's lock.
///
/// # Errors
/// Returns an error if there is no such backup, if its catalog or the cache
/// cannot be read or is refused, if `ask` fails, if the phrase is not a phrase
/// or not the backup's, or if the cache cannot be written.
pub fn unlock(
    config_dir: &Path,
    name: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Keys> {
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    if !super::ownership::owns(&db_file)? {
        return preview_keys(config_dir, name, ask);
    }
    // The catalog is opened first: one of another format is told as such,
    // whatever the cache holds.
    let catalog = crate::db::sqlite::SqliteCatalog::open_to_read(&db_file)?;
    unlock_catalog(config_dir, name, &catalog, ask)
}

pub(crate) fn unlock_catalog(
    config_dir: &Path,
    name: &str,
    catalog: &crate::db::sqlite::SqliteCatalog,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Keys> {
    let public_key = catalog.public_key()?;

    remove_leftover(config_dir, name)?;
    if let Some(keys) = load_keys(config_dir, name, &public_key)? {
        return Ok(Keys::from(keys));
    }

    let keys = derive_keys(name, catalog, ask)?;

    write_keys(
        config_dir,
        name,
        &public_key,
        &keys.naming_key,
        &keys.catalog_key,
    )?;

    Ok(Keys {
        naming_key: std::sync::Arc::new(keys.naming_key),
        catalog_key: std::sync::Arc::new(keys.catalog_key),
    })
}

pub(crate) fn preview_keys(
    config_dir: &Path,
    name: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Keys> {
    let path = config_dir.join(format!("{name}.db"));
    let catalog = crate::db::sqlite::SqliteCatalog::open_to_read(&path)?;
    let public_key = catalog.public_key()?;
    if let Some(keys) = load_keys(config_dir, name, &public_key)? {
        return Ok(keys.into());
    }
    let keys = derive_keys(name, &catalog, ask)?;
    Ok(Keys {
        naming_key: std::sync::Arc::new(keys.naming_key),
        catalog_key: std::sync::Arc::new(keys.catalog_key),
    })
}

/// Derive the identity of the backup `catalog` is of in memory, from the
/// phrase of its founding recipient or of any active recipient (see
/// [`crate::engine::recipients::unlock`]). The private key the phrase gives
/// is not needed here and is dropped at once.
pub(crate) fn derive_keys(
    name: &str,
    catalog: &crate::db::sqlite::SqliteCatalog,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Identity> {
    Ok(derive_backup_keys(name, catalog, ask)?.identity)
}

pub(crate) fn derive_backup_keys(
    name: &str,
    catalog: &crate::db::sqlite::SqliteCatalog,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<crate::utils::crypto::BackupKeys> {
    let phrase = ask()?;
    let mnemonic = crate::engine::recipients::parse_phrase(&phrase)?;
    Ok(crate::engine::recipients::unlock(catalog, &mnemonic, name)?.keys)
}

/// The keys in the cache of a test backup, checked against the public key of
/// its catalog.
///
/// # Errors
/// Returns an error if the catalog or the cache cannot be read, or if there
/// is no cache.
#[cfg(test)]
pub(crate) fn cached_keys(config_dir: &Path, name: &str) -> Result<Keys> {
    let public_key =
        crate::db::sqlite::SqliteCatalog::open_to_read(&config_dir.join(format!("{name}.db")))?
            .public_key()?;
    load_keys(config_dir, name, &public_key)?
        .map(Keys::from)
        .ok_or_else(|| anyhow!("no key cache of {name}"))
}

/// The naming key in the cache of a test backup, checked against the public key
/// of its catalog.
///
/// # Errors
/// Returns an error if the catalog or the cache cannot be read.
#[cfg(test)]
pub(crate) fn cached_naming_key(
    config_dir: &Path,
    name: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let public_key =
        crate::db::sqlite::SqliteCatalog::open_to_read(&config_dir.join(format!("{name}.db")))?
            .public_key()?;
    Ok(load_keys(config_dir, name, &public_key)?.map(|keys| keys.naming_key))
}

// `backup` targets unix only (Linux, macOS, FreeBSD). The key cache must be
// created with owner-only permissions, which relies on unix mode bits; rather
// than ship a weaker file on other platforms, fail the build.
#[cfg(not(unix))]
compile_error!("backup supports unix targets only (Linux, macOS, FreeBSD)");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::crypto::backup_keys;
    use bip39::{Language, Mnemonic};
    use std::os::unix::fs::PermissionsExt;

    fn keys() -> Result<crate::utils::crypto::BackupKeys> {
        backup_keys(&Mnemonic::generate_in(
            Language::English,
            bip39::WordCount::Words12,
        )?)
    }

    #[test]
    fn the_keys_come_back_for_their_own_backup_only() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let (ours, theirs) = (keys()?, keys()?);
        assert!(load_keys(dir.path(), "demo", &ours.public_key)?.is_none());

        write_keys(
            dir.path(),
            "demo",
            &ours.public_key,
            &ours.naming_key,
            &ours.catalog_key,
        )?;
        let loaded = load_keys(dir.path(), "demo", &ours.public_key)?
            .ok_or_else(|| anyhow!("missing cache"))?;
        assert_eq!(*loaded.naming_key, *ours.naming_key);
        assert_eq!(loaded.catalog_key.as_bytes(), ours.catalog_key.as_bytes());

        // Read for another backup, it is refused, and it is not taken for a
        // cache that is not there.
        let Err(err) = load_keys(dir.path(), "demo", &theirs.public_key) else {
            return Err(anyhow!("a cache of another backup was taken"));
        };
        assert!(err.to_string().contains("Remove it"), "{err:#}");

        // Only the cache is left in the directory, owner-only.
        let names: Vec<_> = std::fs::read_dir(dir.path())?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<_, _>>()?;
        assert_eq!(names, vec![std::ffi::OsString::from("demo.wkey")]);
        let mode = std::fs::metadata(wkey_path(dir.path(), "demo"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        Ok(())
    }

    #[test]
    fn a_damaged_cache_is_refused() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let ours = keys()?;
        write_keys(
            dir.path(),
            "demo",
            &ours.public_key,
            &ours.naming_key,
            &ours.catalog_key,
        )?;
        let path = wkey_path(dir.path(), "demo");
        let good = general_purpose::STANDARD.decode(std::fs::read(&path)?.trim_ascii())?;

        let mut cases: Vec<Vec<u8>> = Vec::new();
        // Each byte changed, one at a time.
        for at in 0..good.len() {
            let mut bytes = good.clone();
            if let Some(byte) = bytes.get_mut(at) {
                *byte ^= 1;
            }
            cases.push(general_purpose::STANDARD.encode(bytes).into_bytes());
        }
        // Cut short, made longer, the 32 bytes of a cache of the earlier
        // layout, and what is not base64.
        cases.push(
            general_purpose::STANDARD
                .encode(good.get(..96).unwrap_or_default())
                .into_bytes(),
        );
        cases.push(
            general_purpose::STANDARD
                .encode([good.as_slice(), &[0]].concat())
                .into_bytes(),
        );
        cases.push(
            general_purpose::STANDARD
                .encode(ours.naming_key.as_slice())
                .into_bytes(),
        );
        cases.push(b"not base64!".to_vec());
        cases.push(Vec::new());
        for case in cases {
            std::fs::write(&path, &case)?;
            assert!(
                load_keys(dir.path(), "demo", &ours.public_key).is_err(),
                "{}",
                String::from_utf8_lossy(&case)
            );
        }

        // What cannot be read is not taken for a cache that is not there.
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(load_keys(dir.path(), "demo", &ours.public_key).is_err());
        Ok(())
    }

    #[test]
    fn a_cache_is_replaced_whole() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let (old, new) = (keys()?, keys()?);
        write_keys(
            dir.path(),
            "demo",
            &old.public_key,
            &old.naming_key,
            &old.catalog_key,
        )?;
        // A file that is there with wider permissions is replaced by a new one.
        std::fs::set_permissions(
            wkey_path(dir.path(), "demo"),
            std::fs::Permissions::from_mode(0o644),
        )?;
        write_keys(
            dir.path(),
            "demo",
            &new.public_key,
            &new.naming_key,
            &new.catalog_key,
        )?;
        assert!(load_keys(dir.path(), "demo", &new.public_key)?.is_some());
        let mode = std::fs::metadata(wkey_path(dir.path(), "demo"))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // A directory that cannot be written to keeps the cache it has.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500))?;
        let refused = write_keys(
            dir.path(),
            "demo",
            &old.public_key,
            &old.naming_key,
            &old.catalog_key,
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        if refused.is_ok() {
            // Run as root: nothing to see.
            return Ok(());
        }
        assert!(load_keys(dir.path(), "demo", &new.public_key)?.is_some());
        Ok(())
    }

    /// Only a regular file with permissions for its owner alone is taken
    /// (any group or other bit is refused): a link (to
    /// a cache or to nothing) is not followed, a pipe does not hold the read,
    /// and nothing of that is taken for a cache that is not there.
    #[test]
    fn a_cache_is_an_owner_only_regular_file() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let ours = keys()?;
        let elsewhere = dir.path().join("elsewhere");
        crate::engine::create::make_config_dir(&elsewhere)?;
        write_keys(
            &elsewhere,
            "demo",
            &ours.public_key,
            &ours.naming_key,
            &ours.catalog_key,
        )?;
        let cache = wkey_path(dir.path(), "demo");
        let load = || load_keys(dir.path(), "demo", &ours.public_key);

        std::os::unix::fs::symlink(wkey_path(&elsewhere, "demo"), &cache)?;
        assert!(load().is_err());
        std::fs::remove_file(&cache)?;
        std::os::unix::fs::symlink(dir.path().join("nothing"), &cache)?;
        assert!(load().is_err());
        std::fs::remove_file(&cache)?;

        assert!(
            std::process::Command::new("mkfifo")
                .arg(&cache)
                .status()?
                .success()
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        let (path, public_key) = (dir.path().to_path_buf(), ours.public_key);
        std::thread::spawn(move || {
            let _ = sender.send(load_keys(&path, "demo", &public_key).is_err());
        });
        assert!(receiver.recv_timeout(std::time::Duration::from_secs(10))?);
        std::fs::remove_file(&cache)?;

        std::fs::copy(wkey_path(&elsewhere, "demo"), &cache)?;
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o644))?;
        let Err(err) = load() else {
            return Err(anyhow!("took a cache that others can read"));
        };
        assert!(err.to_string().contains("mode 644"), "{err:#}");
        // Any group or other bit is refused, one that lets nobody read or
        // write included, and told as a permission, not as reading.
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o610))?;
        let Err(err) = load() else {
            return Err(anyhow!("took a cache with a group permission"));
        };
        let said = err.to_string();
        assert!(
            said.contains("has group or other permissions set (mode 610)"),
            "{said}"
        );
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o600))?;
        assert!(load()?.is_some());

        // A long file is not read whole, and is refused, even when what is
        // within the limit is a whole cache.
        let whole = std::fs::read(&cache)?;
        for len in [CACHE_READ_MAX + 1, 64 * 1024] {
            let mut long = whole.clone();
            long.resize(len, b' ');
            std::fs::write(&cache, long)?;
            assert!(load().is_err(), "{len}");
        }
        let mut at_limit = whole;
        at_limit.resize(CACHE_READ_MAX, b' ');
        std::fs::write(&cache, at_limit)?;
        assert!(load()?.is_some());
        Ok(())
    }

    #[test]
    fn a_foreign_temporary_cache_is_not_removed() -> Result<()> {
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let dir = crate::engine::testing::temp_config()?;
        let tmp = dir.path().join(".demo.tmp.wkey");
        std::fs::write(&tmp, b"leftover")?;
        rustix::fs::chown(&tmp, Some(rustix::fs::Uid::from_raw(65534)), None)?;
        let err = remove_leftover(dir.path(), "demo")
            .err()
            .ok_or_else(|| anyhow!("removed a foreign cache"))?;
        assert!(
            err.to_string().contains("chown")
                && err
                    .to_string()
                    .ends_with(&format!(":\n{}", escaped_path(&tmp))),
            "{err}"
        );
        assert_eq!(std::fs::read(&tmp)?, b"leftover");
        Ok(())
    }

    /// What a write that was stopped left is removed by the next write, or
    /// by [`remove_leftover`], and the cache is published whole.
    #[test]
    fn a_stopped_write_leaves_nothing_behind() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let ours = keys()?;
        let tmp = new_cache_path(dir.path(), "demo");
        std::fs::write(&tmp, b"half a cache")?;
        write_keys(
            dir.path(),
            "demo",
            &ours.public_key,
            &ours.naming_key,
            &ours.catalog_key,
        )?;
        assert!(!tmp.exists());
        assert!(load_keys(dir.path(), "demo", &ours.public_key)?.is_some());

        std::fs::write(&tmp, b"half a cache")?;
        remove_leftover(dir.path(), "demo")?;
        assert!(!tmp.exists());
        remove_leftover(dir.path(), "demo")?;
        assert!(is_key_cache_name(tmp.file_name().unwrap_or_default()));

        // The name of the new file is short enough for the longest name a
        // backup can have where a name has at most 255 bytes.
        let longest = "n".repeat(237);
        assert!(
            new_cache_path(dir.path(), &longest)
                .file_name()
                .is_some_and(|name| name.len() <= 255)
        );
        Ok(())
    }

    /// A name that could lead out of the configuration directory is refused
    /// before anything is read, written or removed.
    #[test]
    fn a_name_cannot_lead_elsewhere() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let inner = dir.path().join("cfg");
        crate::engine::create::make_config_dir(&inner)?;
        let outside = dir.path().join("t.tmp.wkey");
        std::fs::write(&outside, b"not ours")?;
        let ours = keys()?;
        for name in ["./t", "../t", "t/u", "", ".t"] {
            assert!(remove_leftover(&inner, name).is_err(), "{name}");
            assert!(load_keys(&inner, name, &ours.public_key).is_err(), "{name}");
            assert!(
                write_keys(
                    &inner,
                    name,
                    &ours.public_key,
                    &ours.naming_key,
                    &ours.catalog_key
                )
                .is_err(),
                "{name}"
            );
        }
        assert_eq!(std::fs::read(&outside)?, b"not ours");
        assert_eq!(std::fs::read_dir(&inner)?.count(), 0);
        Ok(())
    }

    #[test]
    fn only_key_caches_are_left_out() {
        for (name, left_out) in [
            ("demo.wkey", true),
            (".demo.0123456789abcdef.wkey", true),
            ("demo.db", false),
            ("demo.wkey.bak", false),
            ("wkey", false),
        ] {
            assert_eq!(is_key_cache_name(OsStr::new(name)), left_out, "{name}");
        }
    }
}
