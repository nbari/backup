//! Observe each source and read its bytes only when the scan needs them.

mod retry;

use retry::RetryList;
pub(super) use retry::RetryScan;

use super::{
    AttributeLook, ContentId, LockShare, ScanCtx, Scanned, ScannedFile, SealKeys, StatCacheReader,
    Stop, Unchecked, Volumes, log_key_cache, log_skipped_entry, packs::ScanPacking, wkey,
};
use crate::engine::walk::{CacheTag, Listed, MountIdentity, UnreadReason, open_plainly};
use crate::engine::{
    progress::{Progress, ScanRead},
    seal::chunks::Manifest,
};
use crate::utils::{
    attributes::{self, Notices, Snapshot},
    file_flags::Observation as Flags,
    format::escaped_path,
    hash::{ReadObservation, hash_read, open_plain_at},
    stat::Observed,
};
use anyhow::{Context, Result};
use rustix::fs::FileType;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError, atomic::Ordering},
    time::{Instant, SystemTime},
};

pub(super) struct SourceScan {
    cache: Arc<StatCacheReader>,
    rehash: bool,
    supply_indirect: bool,
    key_caches: HashSet<(u64, u64)>,
    naming_key: Arc<SealKeys>,
    packing: Option<Arc<ScanPacking>>,
    meter: Option<Arc<Progress>>,
    stop: Stop,
    _lock: LockShare,
    linked_reads: InFlightLinks,
    retries: Option<Mutex<RetryList>>,
    volumes: Arc<Volumes>,
    notices: Arc<Notices>,
    #[cfg(test)]
    retry_clock: Option<SystemTime>,
    #[cfg(test)]
    attribute_open: Option<super::packs::testing::AttributeOpen>,
    #[cfg(test)]
    attribute_capture: Option<super::packs::testing::AttributeCapture>,
    #[cfg(test)]
    trust_attributes: bool,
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
    Hit(ReadFile),
    Link(Observed),
    Miss,
}

// Keep the common result inline so a scan needs no allocation for this enum.
#[allow(clippy::large_enum_variant)]
enum ReadFile {
    Found(Scanned),
    KeyCache,
    Vanished(io::Error),
    Unread(io::Error),
}

const RETRY_BYTES: u64 = 32 * 1024 * 1024;

struct Reading {
    hash: ContentId,
    manifest: Option<Manifest>,
    size: u64,
    observed: Observed,
    racy: bool,
    torn: bool,
    attrs: Snapshot,
}

struct SourceReader<'a, 'p, R> {
    input: R,
    stop: &'a Stop,
    credit: Option<&'a mut ScanRead<'p>>,
    #[cfg(test)]
    midread: Option<(u64, &'a super::packs::testing::SourceMidread, &'a Path)>,
}

impl<R: Read> Read for SourceReader<'_, '_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            // Some readers retry Interrupted indefinitely.
            return Err(io::Error::other("the run stopped while reading the source"));
        }
        #[cfg(test)]
        let buffer = match self.midread.as_mut() {
            Some((0, _, _)) => {
                if let Some((_, hook, path)) = self.midread.take() {
                    hook(path)?;
                }
                buffer
            }
            Some((left, _, _)) => {
                let limit = usize::try_from(*left)
                    .unwrap_or(usize::MAX)
                    .min(buffer.len());
                buffer.get_mut(..limit).unwrap_or_default()
            }
            None => buffer,
        };
        let n = self.input.read(buffer)?;
        #[cfg(test)]
        if let Some((left, ..)) = self.midread.as_mut() {
            *left -= n as u64;
        }
        if n != 0
            && let Some(credit) = &mut self.credit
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
            supply_indirect: ctx.supply_indirect,
            key_caches: ctx.key_caches.files.clone(),
            naming_key: ctx.naming_key.clone(),
            packing: ctx.packing.clone(),
            meter: ctx.meter.cloned(),
            stop: ctx.stop.clone(),
            _lock: ctx.lock.clone(),
            linked_reads: InFlightLinks::default(),
            retries: ctx.packing.as_ref().map(|_| Mutex::default()),
            volumes,
            notices,
            #[cfg(test)]
            retry_clock: super::packs::testing::HOOKS
                .try_with(|hooks| hooks.retry_clock)
                .ok()
                .flatten(),
            #[cfg(test)]
            attribute_open: super::packs::testing::HOOKS
                .try_with(|hooks| hooks.attribute_open.clone())
                .ok()
                .flatten(),
            #[cfg(test)]
            attribute_capture: super::packs::testing::HOOKS
                .try_with(|hooks| hooks.attribute_capture.clone())
                .ok()
                .flatten(),
            #[cfg(test)]
            trust_attributes: super::packs::testing::HOOKS
                .try_with(|hooks| hooks.trust_attributes)
                .unwrap_or_default(),
        }
    }

    fn trust_attributes(&self, dev: u64) -> bool {
        #[cfg(test)]
        if self.trust_attributes {
            return true;
        }
        self.volumes.trust_attributes(dev)
    }

    #[cfg_attr(not(test), allow(clippy::unused_self))]
    fn capture_attributes(
        &self,
        path: &Path,
        fd: BorrowedFd<'_>,
        observed: Observed,
        directory: bool,
        access: bool,
    ) -> Snapshot {
        #[cfg(test)]
        if let Some(snapshot) = self
            .attribute_capture
            .as_ref()
            .and_then(|capture| capture(path))
        {
            return snapshot;
        }
        let _ = path;
        attributes::stable(
            fd,
            observed,
            directory,
            access,
            self.packing.as_deref().map(ScanPacking::scratch),
        )
    }

    pub(super) async fn read(
        self: &Arc<Self>,
        listed: Listed,
        log: Option<&Path>,
    ) -> Result<Result<Option<Scanned>, UnreadReason>> {
        let Listed {
            path,
            directory,
            tag,
        } = listed;
        let cache_tag = tag.is_some();
        let cached = self.cached(&path, directory.clone()).await?;
        let result = match cached {
            CacheLook::Hit(result) => result,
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
            ReadFile::Found(mut scanned) => {
                scanned.cache_tag = cache_tag;
                if self.retries.is_none() && scanned.file.torn {
                    log_skipped_entry(
                        log,
                        &format!(
                            "Changed while it was read, recorded as read and read again next run: {}",
                            escaped_path(&path)
                        ),
                    )
                    .await?;
                }
                Ok(Ok(Some(scanned)))
            }
            ReadFile::KeyCache => {
                log_key_cache(log, &path).await?;
                Ok(Ok(None))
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
                    UnreadReason::Failed(
                        err.raw_os_error().unwrap_or_default(),
                        "it could not be read".to_owned(),
                    )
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
        let look = self.capture_attributes(path, fd, observed, true, true);
        self.notices.note(look.missing, path);
        look
    }

    pub(super) async fn stage_attributes<T: Send + 'static>(
        &self,
        stage: impl FnOnce(&ScanPacking, &Stop) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let stop = self.stop.clone();
        self.packing
            .as_ref()
            .context("Missing attribute packing")?
            .read(move |packing| stage(packing, &stop))
            .await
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
            let Ok(mut observed) = observe_at(&path, &directory) else {
                return CacheLook::Miss;
            };
            if observed.signature.has_saturated_time() {
                return CacheLook::Miss;
            }
            let hit = path
                .parent()
                .zip(path.file_name())
                .and_then(|(parent, name)| {
                    let unchecked = cache.volumes.unchecked_on(observed.signature.dev)?;
                    match cache.directory(parent) {
                        Ok(files) => files
                            .unchanged_with_attributes(name, &observed.signature, unchecked)
                            .map(|(hash, weak, full, seen, flags)| {
                                let trust = scan.trust_attributes(observed.signature.dev);
                                let supply =
                                    scan.supply_indirect && files.has_indirect_attributes(name);
                                (hash, weak, trust, full, seen, supply, flags)
                            }),
                        Err(err) => {
                            tracing::debug!(
                                "the stat cache could not be used, the file is read: {err:#}"
                            );
                            None
                        }
                    }
                });
            if let Some((hash, weak, trust, full, seen, supply, flags)) = hit {
                let checked = weak == Unchecked::NONE;
                // Not opened for its first bytes: the reading that gave this
                // content its record has checked them.
                if scan.is_key_cache(&observed) {
                    return CacheLook::Hit(ReadFile::KeyCache);
                }
                let current = trust && full && checked;
                let attrs = if current && seen && !supply {
                    AttributeLook::Cached
                } else {
                    let look = scan.look_only(&path, &directory, &mut observed, checked);
                    if current
                        && !look.reusable()
                        && check_named(&path, &directory, observed).is_ok()
                    {
                        AttributeLook::NotSeen
                    } else {
                        let seen = look.reusable() && !observed.is_racy(clock) && trust;
                        AttributeLook::Read(look, seen)
                    }
                };
                // On Linux the name lookup has no flags. A verified cache
                // hit still has them when the descriptor look was refused.
                if matches!(attrs, AttributeLook::Cached | AttributeLook::NotSeen)
                    && matches!(
                        observed.attributes.flags,
                        Flags::Omitted | Flags::Unreadable
                    )
                {
                    observed.attributes.flags = flags;
                }
                return CacheLook::Hit(ReadFile::Found(Scanned {
                    file: ScannedFile {
                        path,
                        hash,
                        observed,
                        racy: false,
                        torn: false,
                        weak,
                    },
                    cache_tag: false,
                    read_bytes: None,
                    cached: true,
                    sealed: false,
                    attrs,
                }));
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
        listed: &mut Observed,
        record_access: bool,
    ) -> Snapshot {
        let mut look = || -> std::result::Result<Snapshot, u8> {
            let name = path.file_name().ok_or(attributes::UNSTABLE)?;
            check_named(path, directory, *listed)?;
            #[cfg(test)]
            if let Some(open) = &self.attribute_open {
                open(path).map_err(|err| look_error(&err))?;
            }
            let file = open_plain_at(directory.as_fd(), name)
                .map_err(|err| look_error(&err))?
                .ok_or(attributes::UNSTABLE)?;
            let mut opened = Observed::of(&file.metadata().map_err(|err| look_error(&err))?);
            if opened.signature != listed.signature
                || !opened.attributes.same_access(listed.attributes)
            {
                return Err(attributes::UNSTABLE);
            }
            let mut snapshot =
                self.capture_attributes(path, file.as_fd(), *listed, false, record_access);
            if !record_access {
                snapshot.withhold_capability();
            }
            opened.capture_flags(file.as_fd());
            check_named(path, directory, *listed)?;
            listed.attributes.flags = opened.attributes.flags;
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
        if let Ok(mut observed) = observe_at(&path, directory)
            && observed.signature.dev == listed.signature.dev
            && observed.signature.ino == listed.signature.ino
            && !self.is_key_cache(&observed)
            && !observed.is_racy(clock)
            && let Some((hash, flags, attrs)) = self.cache.linked_content(&observed)
        {
            // The matching name read from this inode in this scan checked
            // the writer prefix before remembering the content.
            let trust = self.trust_attributes(observed.signature.dev);
            let attrs = if let Some(attrs) = attrs.filter(|_| trust).filter(Snapshot::reusable) {
                self.notices.note(attrs.missing, &path);
                observed.attributes.flags = flags;
                attrs
            } else {
                self.look_only(&path, directory, &mut observed, true)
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
                cache_tag: false,
                read_bytes: None,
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
        let is_tag = tag.is_some();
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

        let mut credit = self.meter.as_ref().map(|meter| {
            meter.scan_read(&path, observation.observed.signature.size, Instant::now())
        });
        let limit = observation
            .observed
            .signature
            .size
            .saturating_add(RETRY_BYTES + 1);
        let read = match self.read_attempt(
            &path,
            directory,
            &file,
            observation,
            &prefix,
            packing,
            limit,
            credit.as_mut(),
        )? {
            Ok(Some(read)) => read,
            Ok(None) => {
                if let Some(credit) = credit {
                    credit.finish(0);
                }
                return Ok(ReadFile::KeyCache);
            }
            Err(err) => return Ok(ReadFile::Unread(err)),
        };
        if let Some(credit) = credit {
            credit.finish(read.size);
        }
        if let Some(retries) = &self.retries
            && (read.torn
                || (read.racy
                    && read.observed.signature.size <= RETRY_BYTES
                    && read.size <= RETRY_BYTES))
            && let (Ok(parent), Ok(mount)) =
                (MountIdentity::of(directory), MountIdentity::of(&file))
        {
            let born = file.metadata().ok().and_then(|meta| meta.created().ok());
            retries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(retry::Retry {
                    path: path.clone(),
                    parent,
                    mount,
                    tag: is_tag.then_some(retry::Tag { prefix }),
                    born,
                    observed: read.observed,
                    hash: read.hash,
                    torn: read.torn,
                    size: read.size,
                    changed: false,
                });
        }
        Ok(ReadFile::Found(self.scanned(path, packing, read)?))
    }

    fn scanned(
        &self,
        path: PathBuf,
        packing: Option<&ScanPacking>,
        read: Reading,
    ) -> Result<Scanned> {
        let Reading {
            hash,
            manifest,
            size,
            observed,
            racy,
            torn,
            attrs,
        } = read;
        self.notices.note(attrs.missing, &path);
        let trust = self.trust_attributes(observed.signature.dev);
        let attrs_seen = attrs.reusable() && !racy && !torn && trust;
        let sealed = if let (Some(packing), Some(manifest)) = (packing, manifest) {
            packing.record(hash, manifest)?;
            true
        } else {
            false
        };
        let file = ScannedFile {
            path,
            hash,
            observed,
            racy,
            torn,
            weak: Unchecked::NONE,
        };
        if !self.rehash {
            self.cache.remember(&file, attrs_seen.then_some(&attrs));
        }
        // A content read (including --rehash) can succeed even when its
        // attribute look fails. Keep previous metadata only with full evidence.
        let preserve = !attrs.reusable() && !torn && trust && self.has_attribute_evidence(&file);
        Ok(Scanned {
            file,
            cache_tag: false,
            read_bytes: Some(size),
            cached: false,
            sealed,
            attrs: if preserve {
                AttributeLook::NotSeen
            } else {
                AttributeLook::Read(attrs, attrs_seen)
            },
        })
    }

    fn has_attribute_evidence(&self, file: &ScannedFile) -> bool {
        file.path
            .parent()
            .zip(file.path.file_name())
            .is_some_and(|(parent, name)| {
                self.cache
                    .directory(parent)
                    .is_ok_and(|files| files.attribute_evidence(name, &file.observed.signature).0)
            })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_attempt(
        &self,
        path: &Path,
        directory: &OwnedFd,
        file: &File,
        mut observation: ReadObservation,
        prefix: &[u8],
        packing: Option<&ScanPacking>,
        limit: u64,
        credit: Option<&mut ScanRead<'_>>,
    ) -> Result<io::Result<Option<Reading>>> {
        #[cfg(test)]
        if let Some(packing) = packing {
            packing.opened(path)?;
        }
        observation.observed.capture_flags(file.as_fd());
        let mut input = SourceReader {
            input: prefix.chain(file).take(limit),
            stop: &self.stop,
            credit,
            #[cfg(test)]
            midread: packing
                .and_then(ScanPacking::source_midread)
                .map(|hook| (observation.observed.signature.size / 2, hook, path)),
        };
        let mut checked_prefix = Vec::new();
        match wkey::source_prefix(&mut input, &mut checked_prefix) {
            Ok(true) => return Ok(Ok(None)),
            Ok(false) => {}
            Err(err) => return Ok(Err(err)),
        }
        // A short prefix ended at EOF. Keep bytes appended after that EOF
        // out of this attempt so they cannot complete an unchecked prefix.
        let limit = if checked_prefix.len() < crate::format1::text::WRITER_PREFIX.len() {
            checked_prefix.len() as u64
        } else {
            limit
        };
        let reader = checked_prefix.as_slice().chain(input).take(limit);
        let (hash, size, manifest) = if let Some(packing) = packing {
            match packing.chunk_opened(reader, &self.stop)? {
                Ok((hash, manifest)) => (hash, manifest.size(), Some(manifest)),
                Err(err) => return Ok(Err(err)),
            }
        } else {
            match hash_read(reader, &self.naming_key) {
                Ok((hash, size)) => (hash, size, None),
                Err(err) => return Ok(Err(err)),
            }
        };
        #[cfg(test)]
        if let Some(packing) = packing {
            packing.source_read(path)?;
        }
        let mut attrs =
            self.capture_attributes(path, file.as_fd(), observation.observed, false, true);
        let named = || observe_at(path, directory).ok().map(|now| now.signature);
        #[cfg(test)]
        let checked = if packing.is_some_and(|packing| packing.same_source_tick(path)) {
            file.metadata().map(|stat| {
                let mut after = Observed::of(&stat).signature;
                let mut at_path = named();
                let mut observation = observation;
                observation.same_tick(&mut after, &mut at_path);
                observation.compare(size, &after, at_path.as_ref())
            })
        } else {
            observation.check(file, size, named)
        };
        #[cfg(not(test))]
        let checked = observation.check(file, size, named);
        let (observed, racy, torn) = match checked {
            Ok(checked) => checked,
            Err(err) => return Ok(Err(err)),
        };
        if torn {
            attrs.withhold_capability();
        }
        Ok(Ok(Some(Reading {
            hash,
            manifest,
            size,
            observed,
            racy,
            torn,
            attrs,
        })))
    }

    fn is_key_cache(&self, observed: &Observed) -> bool {
        self.key_caches
            .contains(&(observed.signature.dev, observed.signature.ino))
    }
}

pub(super) fn recheck_link(path: &Path) -> Option<crate::utils::stat::Signature> {
    let directory = open_plainly(path.parent()?, false).ok()?;
    Some(observe_at(path, &directory).ok()?.signature)
}

fn observe_at(path: &Path, directory: &OwnedFd) -> io::Result<Observed> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    let stat = crate::utils::stat::EntryStat::at(directory.as_fd(), name)?;
    if stat.kind == FileType::RegularFile {
        Ok(stat.observed)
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
    if now.signature == expected.signature && expected.matches_listed_attributes(&now) {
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
        let mut other = progress.scan_read(Path::new("other"), 5, std::time::Instant::now());
        let tmp = crate::engine::testing::TempRoot::new()?;
        let path = tmp.path().join("short");
        let stop = Stop::default();
        let mut remaining = Vec::new();
        for fail in [true, false] {
            std::fs::write(&path, b"abc_______")?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)?;
            let size = file.metadata()?.len();
            let mut credit = progress.scan_read(&path, size, std::time::Instant::now());
            file.set_len(3)?;
            let mut reader = SourceReader {
                input: file.chain(FailAtEof(fail)),
                stop: &stop,
                credit: Some(&mut credit),
                midread: None,
            };
            let mut buffer = [0; 4];
            assert_eq!(reader.read(&mut buffer)?, 3);
            remaining.push(snapshot()?.active_bytes);
            assert_eq!(reader.read(&mut buffer).is_err(), fail);
            drop(reader);
            drop(credit);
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
