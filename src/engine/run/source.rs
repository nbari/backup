//! Observe each source and read its bytes only when the scan needs them.

use super::{
    LockShare, NamingKey, ScanCtx, Scanned, ScannedFile, StatCacheReader, Stop, Unchecked, Volumes,
    log_key_cache, log_skipped_entry, packs::ScanPacking,
};
use crate::utils::{
    format::escaped_path,
    hash::{ReadObservation, hash_read, open_plain_at},
    stat::Observed,
};
use anyhow::{Context, Result};
use rustix::fs::{AtFlags, FileType, statat};
use std::{
    collections::HashSet,
    io,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::SystemTime,
};

pub(super) struct SourceScan {
    cache: Option<Arc<StatCacheReader>>,
    key_caches: HashSet<(u64, u64)>,
    naming_key: NamingKey,
    packing: Option<Arc<ScanPacking>>,
    stop: Stop,
    _lock: LockShare,
    linked_reads: InFlightLinks,
}

/// Coordinate cache misses for names of the same file.
#[derive(Default)]
struct InFlightLinks {
    reading: Mutex<HashSet<(u64, u64)>>,
    finished: Condvar,
}

impl InFlightLinks {
    fn begin(&self, inode: (u64, u64)) -> LinkRead<'_> {
        let reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        let mut reading = self
            .finished
            .wait_while(reading, |reading| reading.contains(&inode))
            .unwrap_or_else(PoisonError::into_inner);
        reading.insert(inode);
        LinkRead { links: self, inode }
    }
}

struct LinkRead<'a> {
    links: &'a InFlightLinks,
    inode: (u64, u64),
}

impl Drop for LinkRead<'_> {
    fn drop(&mut self) {
        self.links
            .reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.inode);
        self.links.finished.notify_all();
    }
}

enum CacheLook {
    Hit(ScannedFile),
    Link(Observed),
    Miss,
}

enum ReadFile {
    Found(Scanned),
    KeyCache,
    Unread(io::Error),
}

impl SourceScan {
    pub(super) fn new(ctx: &ScanCtx<'_>, volumes: Arc<Volumes>) -> Self {
        Self {
            cache: (!ctx.rehash)
                .then(|| Arc::new(StatCacheReader::new(ctx.catalog.clone(), volumes))),
            key_caches: ctx.key_caches.files.clone(),
            naming_key: ctx.naming_key.clone(),
            packing: ctx.packing.clone(),
            stop: ctx.stop.clone(),
            _lock: ctx.lock.clone(),
            linked_reads: InFlightLinks::default(),
        }
    }

    pub(super) async fn read(
        self: &Arc<Self>,
        path: PathBuf,
        directory: Arc<OwnedFd>,
        log: &Path,
    ) -> Result<Option<Scanned>> {
        let cached = self.cached(&path, directory.clone()).await?;
        let result = match cached {
            CacheLook::Hit(file) if self.is_key_cache(&file.observed) => ReadFile::KeyCache,
            CacheLook::Hit(file) => ReadFile::Found(Scanned {
                file,
                read: false,
                cached: true,
                sealed: false,
            }),
            look => {
                let (scan, opened_path) = (self.clone(), path.clone());
                let job = move |packing: Option<&ScanPacking>| {
                    scan.read_or_link(opened_path, &directory, look, packing)
                };
                match &self.packing {
                    Some(packing) => packing.read(move |packing| job(Some(packing))).await?,
                    None => tokio::task::spawn_blocking(move || job(None)).await??,
                }
            }
        };
        match result {
            ReadFile::Found(scanned) => {
                if scanned.file.torn {
                    log_skipped_entry(
                        log,
                        &format!(
                            "Changed while it was read, recorded as read and read again next run: {}",
                            escaped_path(&path)
                        ),
                    )
                    .await?;
                }
                Ok(Some(scanned))
            }
            ReadFile::KeyCache => {
                log_key_cache(log, &path).await?;
                Ok(None)
            }
            ReadFile::Unread(err) => {
                log_skipped_entry(
                    log,
                    &format!("Read error for {}: {err}", escaped_path(&path)),
                )
                .await?;
                Ok(None)
            }
        }
    }

    async fn cached(&self, path: &Path, directory: Arc<OwnedFd>) -> Result<CacheLook> {
        let Some(cache) = self.cache.clone() else {
            return Ok(CacheLook::Miss);
        };
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let clock = SystemTime::now();
            let Ok(observed) = observe_at(&path, &directory) else {
                return CacheLook::Miss;
            };
            let hit = path
                .parent()
                .zip(path.file_name())
                .and_then(|(parent, name)| {
                    let unchecked = cache.volumes.unchecked_on(observed.signature.dev)?;
                    match cache.directory(parent) {
                        Ok(files) => files.unchanged(name, &observed.signature, unchecked),
                        Err(err) => {
                            tracing::debug!(
                                "the stat cache could not be used, the file is read: {err:#}"
                            );
                            None
                        }
                    }
                });
            if let Some((hash, weak)) = hit {
                return CacheLook::Hit(ScannedFile {
                    path,
                    hash,
                    observed,
                    racy: false,
                    torn: false,
                    weak,
                });
            }
            if observed.signature.nlink > 1 && !observed.is_racy(clock) {
                CacheLook::Link(observed)
            } else {
                CacheLook::Miss
            }
        })
        .await
        .context("Stat cache worker stopped")
    }

    fn read_or_link(
        &self,
        path: PathBuf,
        directory: &OwnedFd,
        look: CacheLook,
        packing: Option<&ScanPacking>,
    ) -> Result<ReadFile> {
        let (CacheLook::Link(listed), Some(cache)) = (look, &self.cache) else {
            return self.read_opened(path, directory, packing);
        };
        let _link = self
            .linked_reads
            .begin((listed.signature.dev, listed.signature.ino));
        let clock = SystemTime::now();
        if let Ok(observed) = observe_at(&path, directory)
            && observed.signature.dev == listed.signature.dev
            && observed.signature.ino == listed.signature.ino
            && !self.is_key_cache(&observed)
            && !observed.is_racy(clock)
            && let Some(hash) = cache.linked_content(&observed)
        {
            return Ok(ReadFile::Found(Scanned {
                file: ScannedFile {
                    path,
                    hash,
                    observed,
                    racy: false,
                    torn: false,
                    weak: Unchecked::NONE,
                },
                read: false,
                cached: false,
                sealed: false,
            }));
        }
        self.read_opened(path, directory, packing)
    }

    fn read_opened(
        &self,
        path: PathBuf,
        directory: &OwnedFd,
        packing: Option<&ScanPacking>,
    ) -> Result<ReadFile> {
        let name = path.file_name().context("Missing listed file name")?;
        let file = open_plain_at(directory.as_fd(), name);
        let (file, observation) = match file.and_then(|file| {
            let file = file.ok_or_else(|| io::Error::other("not a regular file any more"))?;
            let observation = ReadObservation::before(&file)?;
            Ok((file, observation))
        }) {
            Ok(opened) => opened,
            Err(err) => return Ok(ReadFile::Unread(err)),
        };
        if self.is_key_cache(&observation.observed) {
            return Ok(ReadFile::KeyCache);
        }

        let (hash, size, manifest) = if let Some(packing) = packing {
            #[cfg(test)]
            packing.opened(&path)?;
            match packing.chunk_opened(&file, &self.stop)? {
                Ok((hash, manifest)) => (hash, manifest.size(), Some(manifest)),
                Err(err) => return Ok(ReadFile::Unread(err)),
            }
        } else {
            match hash_read(&file, &self.naming_key) {
                Ok((hash, size)) => (hash, size, None),
                Err(err) => return Ok(ReadFile::Unread(err)),
            }
        };
        let hashed = match observation.finish(&file, hash, size, || {
            observe_at(&path, directory).ok().map(|now| now.signature)
        }) {
            Ok(hashed) => hashed,
            Err(err) => return Ok(ReadFile::Unread(err)),
        };
        let sealed = if let (Some(packing), Some(manifest)) = (packing, manifest) {
            packing.record(hash, manifest)?;
            // The read supplied every chunk of the manifest that is now on record.
            true
        } else {
            false
        };
        let file = ScannedFile {
            path,
            hash: hashed.id,
            observed: hashed.observed,
            racy: hashed.racy,
            torn: hashed.torn,
            weak: Unchecked::NONE,
        };
        if let Some(cache) = &self.cache {
            cache.remember(&file);
        }
        Ok(ReadFile::Found(Scanned {
            file,
            read: true,
            cached: false,
            sealed,
        }))
    }

    fn is_key_cache(&self, observed: &Observed) -> bool {
        self.key_caches
            .contains(&(observed.signature.dev, observed.signature.ino))
    }
}

fn observe_at(path: &Path, directory: &OwnedFd) -> io::Result<Observed> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    let stat = statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(Observed::of_stat(&stat))
    } else {
        Err(io::Error::other("not a regular file any more"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn a_link_read_leaves_other_inodes_free() -> Result<()> {
        let links = InFlightLinks::default();
        thread::scope(|scope| {
            let first = links.begin((1, 1));
            let (done, received) = mpsc::channel();
            let links = &links;
            scope.spawn(move || {
                let _same_number = links.begin((2, 1));
                let _same_previous_slot = links.begin((1, 65));
                done.send(())
            });
            let completed = received.recv_timeout(Duration::from_secs(5));
            drop(first);
            completed.context("Unrelated inodes waited for an active read")
        })?;
        Ok(())
    }
}
