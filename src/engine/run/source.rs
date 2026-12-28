//! Observe each source and read its bytes only when the scan needs them.

use super::{
    LockShare, NamingKey, ScanCtx, Scanned, ScannedFile, StatCacheReader, Stop, Unchecked, Volumes,
    log_key_cache, log_skipped_entry, packs::ScanPacking,
};
use crate::engine::progress::{Progress, ScanRead};
use crate::utils::{
    format::escaped_path,
    hash::{ReadObservation, hash_read, open_plain_at},
    stat::Observed,
};
use anyhow::{Context, Result};
use rustix::fs::{AtFlags, FileType, statat};
use std::{
    collections::HashSet,
    io::{self, Read},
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
    meter: Option<Arc<Progress>>,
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

struct SourceReader<'a, R> {
    input: R,
    credit: Option<ScanRead<'a>>,
}

impl<R: Read> Read for SourceReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buffer)?;
        if n != 0
            && let Some(credit) = &self.credit
        {
            credit.read(n as u64);
        }
        Ok(n)
    }
}

impl SourceScan {
    pub(super) fn new(ctx: &ScanCtx<'_>, volumes: Arc<Volumes>) -> Self {
        Self {
            cache: (!ctx.rehash)
                .then(|| Arc::new(StatCacheReader::new(ctx.catalog.clone(), volumes))),
            key_caches: ctx.key_caches.files.clone(),
            naming_key: ctx.naming_key.clone(),
            packing: ctx.packing.clone(),
            meter: ctx.meter.cloned(),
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

    pub(super) fn file_finished(&self) {
        if let Some(meter) = &self.meter {
            meter.advance(1, 0);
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

        #[cfg(test)]
        if let Some(packing) = packing {
            packing.opened(&path)?;
        }
        let reader = SourceReader {
            input: &file,
            credit: self.meter.as_ref().map(|meter| {
                meter.scan_read(
                    &path,
                    observation.observed.signature.size,
                    std::time::Instant::now(),
                )
            }),
        };
        let (hash, size, manifest) = if let Some(packing) = packing {
            match packing.chunk_opened(reader, &self.stop)? {
                Ok((hash, manifest)) => (hash, manifest.size(), Some(manifest)),
                Err(err) => return Ok(ReadFile::Unread(err)),
            }
        } else {
            match hash_read(reader, &self.naming_key) {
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
    use crate::engine::progress::{Phase, Progress};
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn issue_70b_failed_and_shrunk_reads_release_only_their_remaining_shares() -> Result<()> {
        let progress = Progress::with_scan_workers(2);
        progress.start(Phase::Scan, None, None);
        let snapshot = || progress.snapshot().context("missing scan");
        let other = progress.scan_read(Path::new("other"), 5, std::time::Instant::now());
        let tmp = crate::engine::testing::TempRoot::new()?;
        let path = tmp.path().join("short");
        let mut remaining = Vec::new();
        for fail in [true, false] {
            std::fs::write(&path, b"abc_______")?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)?;
            let size = file.metadata()?.len();
            let credit = Some(progress.scan_read(&path, size, std::time::Instant::now()));
            file.set_len(3)?;
            let mut reader = SourceReader {
                input: file.chain(FailAtEof(fail)),
                credit,
            };
            let mut buffer = [0; 4];
            assert_eq!(reader.read(&mut buffer)?, 3);
            remaining.push(snapshot()?.active_bytes);
            assert_eq!(reader.read(&mut buffer).is_err(), fail);
            drop(reader);
            remaining.push(snapshot()?.active_bytes);
        }
        assert_eq!(remaining, [12, 5, 12, 5]);
        other.read(8);
        drop(other);
        assert_eq!(snapshot()?.active_bytes, 0);
        assert_eq!(snapshot()?.done.bytes, 14);
        Ok(())
    }

    struct FailAtEof(bool);

    impl Read for FailAtEof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                Err(io::Error::other("read failed"))
            } else {
                Ok(0)
            }
        }
    }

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
