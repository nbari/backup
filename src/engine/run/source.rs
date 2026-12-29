//! Observe each source and read its bytes only when the scan needs them.

use super::{
    AttributeLook, LockShare, NamingKey, ScanCtx, Scanned, ScannedFile, StatCacheReader, Stop,
    Unchecked, Volumes, log_key_cache, log_skipped_entry, packs::ScanPacking,
};
use crate::engine::progress::{Progress, ScanRead};
use crate::engine::walk::{CacheTag, Listed, UnreadReason};
use crate::utils::{
    attributes::{self, Notices, Snapshot},
    format::escaped_path,
    hash::{ReadObservation, hash_read, open_plain_at},
    stat::Observed,
};
use anyhow::{Context, Result};
use rustix::fs::{AtFlags, FileType, statat};
use std::{
    collections::HashSet,
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::SystemTime,
};

pub(super) struct SourceScan {
    cache: Arc<StatCacheReader>,
    rehash: bool,
    key_caches: HashSet<(u64, u64)>,
    naming_key: NamingKey,
    packing: Option<Arc<ScanPacking>>,
    meter: Option<Arc<Progress>>,
    stop: Stop,
    _lock: LockShare,
    linked_reads: InFlightLinks,
    volumes: Arc<Volumes>,
    notices: Arc<Notices>,
    #[cfg(test)]
    attribute_open: Option<super::packs::testing::AttributeOpen>,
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
    Hit(Scanned),
    Link(Observed),
    Miss,
}

enum ReadFile {
    Found(Scanned),
    KeyCache,
    Vanished(io::Error),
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
    pub(super) fn new(ctx: &ScanCtx<'_>, volumes: Arc<Volumes>, notices: Arc<Notices>) -> Self {
        Self {
            cache: Arc::new(StatCacheReader::new(ctx.catalog.clone(), volumes.clone())),
            rehash: ctx.rehash,
            key_caches: ctx.key_caches.files.clone(),
            naming_key: ctx.naming_key.clone(),
            packing: ctx.packing.clone(),
            meter: ctx.meter.cloned(),
            stop: ctx.stop.clone(),
            _lock: ctx.lock.clone(),
            linked_reads: InFlightLinks::default(),
            volumes,
            notices,
            #[cfg(test)]
            attribute_open: super::packs::testing::HOOKS
                .try_with(|hooks| hooks.attribute_open.clone())
                .ok()
                .flatten(),
        }
    }

    pub(super) async fn read(
        self: &Arc<Self>,
        listed: Listed,
        log: Option<&Path>,
    ) -> Result<Result<Scanned, UnreadReason>> {
        let Listed {
            path,
            directory,
            tag,
        } = listed;
        let cached = self.cached(&path, directory.clone()).await?;
        let result = match cached {
            CacheLook::Hit(scanned) if self.is_key_cache(&scanned.file.observed) => {
                ReadFile::KeyCache
            }
            CacheLook::Hit(scanned) => ReadFile::Found(scanned),
            look => {
                let (scan, opened_path) = (self.clone(), path.clone());
                let job = move |packing: Option<&ScanPacking>| {
                    scan.read_or_link(opened_path, &directory, &look, packing, tag)
                };
                match &self.packing {
                    Some(packing) => packing.read(move |packing| job(Some(packing))).await?,
                    None => tokio::task::spawn_blocking(move || job(None)).await??,
                }
            }
        };
        let vanished = matches!(result, ReadFile::Vanished(_));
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
                Ok(Ok(scanned))
            }
            ReadFile::KeyCache => {
                log_key_cache(log, &path).await?;
                Ok(Err(UnreadReason::Other("it could not be read".to_owned())))
            }
            ReadFile::Unread(err) | ReadFile::Vanished(err) => {
                log_skipped_entry(
                    log,
                    &format!("Read error for {}: {err}", escaped_path(&path)),
                )
                .await?;
                Ok(Err(if vanished {
                    UnreadReason::Vanished
                } else {
                    UnreadReason::Other("it could not be read".to_owned())
                }))
            }
        }
    }

    pub(super) fn file_finished(&self) {
        if let Some(meter) = &self.meter {
            meter.advance(1, 0);
        }
    }

    pub(super) fn directory_attributes(
        &self,
        fd: BorrowedFd<'_>,
        observed: Observed,
        path: &Path,
    ) -> Snapshot {
        let look = attributes::stable(fd, observed, true, true);
        self.notices.note(look.missing, path);
        look
    }

    async fn cached(self: &Arc<Self>, path: &Path, directory: Arc<OwnedFd>) -> Result<CacheLook> {
        if self.rehash {
            return Ok(CacheLook::Miss);
        }
        let cache = self.cache.clone();
        let path = path.to_path_buf();
        let scan = self.clone();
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
                        Ok(files) => files.unchanged(name, &observed.signature, unchecked).map(
                            |(hash, weak)| {
                                let trust = scan.volumes.trust_attributes(observed.signature.dev);
                                let (full, seen) =
                                    files.attribute_evidence(name, &observed.signature);
                                (hash, weak, trust, full, seen)
                            },
                        ),
                        Err(err) => {
                            tracing::debug!(
                                "the stat cache could not be used, the file is read: {err:#}"
                            );
                            None
                        }
                    }
                });
            if let Some((hash, weak, trust, full, seen)) = hit {
                let checked = weak == Unchecked::NONE;
                let attrs = if trust && full && seen && checked {
                    AttributeLook::Cached
                } else if scan.is_key_cache(&observed) {
                    AttributeLook::NotSeen
                } else {
                    let look = scan.look_only(&path, &directory, observed, checked);
                    if !look.reusable()
                        && full
                        && trust
                        && checked
                        && check_named(&path, &directory, observed).is_ok()
                    {
                        AttributeLook::NotSeen
                    } else {
                        let seen = look.reusable() && !observed.is_racy(clock) && trust;
                        AttributeLook::Read(look, seen)
                    }
                };
                return CacheLook::Hit(Scanned {
                    file: ScannedFile {
                        path,
                        hash,
                        observed,
                        racy: false,
                        torn: false,
                        weak,
                    },
                    read: false,
                    cached: true,
                    sealed: false,
                    attrs,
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

    fn look_only(
        &self,
        path: &Path,
        directory: &OwnedFd,
        listed: Observed,
        record_access: bool,
    ) -> Snapshot {
        let look = || -> std::result::Result<Snapshot, u8> {
            let name = path.file_name().ok_or(attributes::UNSTABLE)?;
            check_named(path, directory, listed)?;
            #[cfg(test)]
            if let Some(open) = &self.attribute_open {
                open(path).map_err(|err| look_error(&err))?;
            }
            let file = open_plain_at(directory.as_fd(), name)
                .map_err(|err| look_error(&err))?
                .ok_or(attributes::UNSTABLE)?;
            if Observed::of(&file.metadata().map_err(|err| look_error(&err))?) != listed {
                return Err(attributes::UNSTABLE);
            }
            let snapshot = attributes::stable(file.as_fd(), listed, false, record_access);
            check_named(path, directory, listed)?;
            Ok(snapshot)
        };
        let look = look().unwrap_or_else(|bit| Snapshot::failed(false, bit));
        self.notices.note(look.missing, path);
        look
    }

    fn read_or_link(
        &self,
        path: PathBuf,
        directory: &OwnedFd,
        look: &CacheLook,
        packing: Option<&ScanPacking>,
        tag: Option<Box<CacheTag>>,
    ) -> Result<ReadFile> {
        let CacheLook::Link(listed) = look else {
            return self.read_opened(path, directory, packing, tag);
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
            && let Some((hash, attrs)) = self.cache.linked_content(&observed)
        {
            let trust = self.volumes.trust_attributes(observed.signature.dev);
            let attrs = if let Some(attrs) = attrs.filter(|_| trust).filter(Snapshot::reusable) {
                self.notices.note(attrs.missing, &path);
                attrs
            } else {
                self.look_only(&path, directory, observed, true)
            };
            let attrs_seen = trust && attrs.reusable();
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
                attrs: AttributeLook::Read(attrs, attrs_seen),
            }));
        }
        self.read_opened(path, directory, packing, tag)
    }

    fn read_opened(
        &self,
        path: PathBuf,
        directory: &OwnedFd,
        packing: Option<&ScanPacking>,
        tag: Option<Box<CacheTag>>,
    ) -> Result<ReadFile> {
        let name = path.file_name().context("Missing listed file name")?;
        let (file, observation, prefix) = if let Some(tag) = tag {
            (tag.file, tag.observation, tag.prefix)
        } else {
            let file = match open_plain_at(directory.as_fd(), name) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    return Ok(ReadFile::Unread(io::Error::other(
                        "not a regular file any more",
                    )));
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                    return Ok(ReadFile::Vanished(err));
                }
                Err(err) => return Ok(ReadFile::Unread(err)),
            };
            let observation = match ReadObservation::before(&file) {
                Ok(observation) => observation,
                Err(err) => return Ok(ReadFile::Unread(err)),
            };
            (file, observation, Vec::new())
        };
        if self.is_key_cache(&observation.observed) {
            return Ok(ReadFile::KeyCache);
        }

        #[cfg(test)]
        if let Some(packing) = packing {
            packing.opened(&path)?;
        }
        let reader = SourceReader {
            input: prefix.as_slice().chain(&file),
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
        let attrs = attributes::stable(file.as_fd(), observation.observed, false, true);
        let hashed = match observation.finish(&file, hash, size, || {
            observe_at(&path, directory).ok().map(|now| now.signature)
        }) {
            Ok(hashed) => hashed,
            Err(err) => return Ok(ReadFile::Unread(err)),
        };
        self.notices.note(attrs.missing, &path);
        let trust = self.volumes.trust_attributes(hashed.observed.signature.dev);
        let attrs_seen = attrs.reusable() && !hashed.racy && !hashed.torn && trust;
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
        if !self.rehash {
            self.cache.remember(&file, attrs_seen.then_some(&attrs));
        }
        // A content read (including --rehash) can succeed even when its
        // attribute look fails. Keep previous metadata only with full evidence.
        let preserve = !attrs.reusable()
            && !hashed.torn
            && trust
            && file
                .path
                .parent()
                .zip(file.path.file_name())
                .is_some_and(|(parent, name)| {
                    self.cache.directory(parent).is_ok_and(|files| {
                        files.attribute_evidence(name, &file.observed.signature).0
                    })
                });
        Ok(ReadFile::Found(Scanned {
            file,
            read: true,
            cached: false,
            sealed,
            attrs: if preserve {
                AttributeLook::NotSeen
            } else {
                AttributeLook::Read(attrs, attrs_seen)
            },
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
        Err(io::Error::from_raw_os_error(libc::ESTALE))
    }
}

fn check_named(
    path: &Path,
    directory: &OwnedFd,
    expected: Observed,
) -> std::result::Result<(), u8> {
    let now = observe_at(path, directory).map_err(|err| look_error(&err))?;
    if now == expected {
        Ok(())
    } else {
        Err(attributes::UNSTABLE)
    }
}

fn look_error(err: &io::Error) -> u8 {
    match err.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::ESTALE) => attributes::UNSTABLE,
        _ => attributes::REFUSED,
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
