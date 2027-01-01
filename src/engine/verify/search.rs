//! Recipient-assisted repair of live chunks without a counted copy.

mod salvage;

use crate::{
    db::sqlite::{PackSource, PackWork, SearchEntry, SqliteCatalog},
    engine::{
        format1,
        lock::CatalogLock,
        recipients,
        restore::{self, PackKeys, Reader},
        scratch::PackPlan,
    },
    format1::words::Words,
    storage::{ObjectKey, PackEvidence, Store, read_pack_evidence, spool::Scratch},
};
use anyhow::{Context, Result};
use std::{fmt::Write as _, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    Found,
    Gone,
    Unknown,
}

#[derive(Default)]
pub struct SearchedSite {
    pub id: i64,
    pub label: String,
    /// Recorded pack names checked, including names no longer counted here.
    pub places: u64,
    /// Pack names whose current object was confirmed absent.
    pub absent: u64,
    /// Version listings completed, including buckets proved never versioned.
    pub histories: u64,
    pub versions: u64,
    pub markers: u64,
    /// None if the current inventory did not finish.
    pub undescribed: Option<u64>,
    /// Obstacles and up to twenty pack names. A later good copy still wins.
    pub reason: Option<String>,
    pub failed_packs: u64,
}

impl SearchedSite {
    fn failed(&mut self, pack: &PackSource, why: &str) {
        self.failed_packs += 1;
        if self.failed_packs <= 20 {
            let reason = self.reason.get_or_insert_with(String::new);
            if !reason.is_empty() {
                reason.push_str("; ");
            }
            let _ = write!(reason, "pack {}: {why}", pack.hash);
        }
    }

    fn finish_failures(&mut self) {
        if self.failed_packs > 20
            && let Some(reason) = &mut self.reason
        {
            let _ = write!(reason, "; {} more packs", self.failed_packs - 20);
        }
    }
}

pub(super) fn bad_sector(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.raw_os_error() == Some(libc::EIO))
    })
}

pub struct LossSearch {
    pub sites: Vec<SearchedSite>,
    pub excluded: Vec<String>,
    pub save_failure: Option<String>,
    pub saved: u64,
    pub unmapped: u64,
    pub accepted_unmapped: u64,
    work: Arc<PackPlan>,
    incomplete: bool,
}

impl LossSearch {
    /// Candidate names in pack number order, including ones skipped after recovery.
    /// Start with zero. A refused site has zero places and a reason.
    ///
    /// # Errors
    /// Returns an error if scratch cannot be read.
    pub fn places_after(&self, after: i64) -> Result<Vec<(i64, ObjectKey)>> {
        Ok(self
            .work
            .with(|db| db.search_packs(after))?
            .into_iter()
            .map(|pack| (pack.id, ObjectKey::Pack(pack.hash, pack.len)))
            .collect())
    }

    /// Start at zero, then pass the last chunk number until the page is empty.
    /// Gone covers recorded destination locations only, not source files.
    ///
    /// # Errors
    /// Returns an error if scratch cannot be read.
    pub fn chunks_after(&self, after: i64) -> Result<Vec<(i64, Finding)>> {
        self.page(after, false)
    }

    /// Previously accepted losses are searched but need no new answer.
    ///
    /// # Errors
    /// Returns an error if scratch cannot be read.
    pub fn accepted_after(&self, after: i64) -> Result<Vec<(i64, Finding)>> {
        self.page(after, true)
    }

    fn page(&self, after: i64, accepted: bool) -> Result<Vec<(i64, Finding)>> {
        Ok(self
            .work
            .with(|db| db.search_results(after, accepted))?
            .into_iter()
            .map(|(id, found, uncertain)| {
                let state = if found {
                    Finding::Found
                } else if uncertain || self.incomplete {
                    Finding::Unknown
                } else {
                    Finding::Gone
                };
                (id, state)
            })
            .collect())
    }
}

struct Search<'a> {
    lock: Arc<CatalogLock>,
    catalog: &'a SqliteCatalog,
    reader: Reader<'a>,
    keys: PackKeys,
    work: Arc<PackPlan>,
    scratch: Scratch,
}

/// Search every known place of every live chunk without a counted copy.
/// The caller holds the writer lock across this pass and subsequent source
/// repair and publication. This pass neither accepts losses nor removes data.
///
/// # Errors
/// Refuses an invalid lock or recipient and scratch and catalog errors.
/// A storage failure accompanies the findings in `save_failure`.
pub async fn search_missing(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    words: Words,
) -> Result<LossSearch> {
    catalog.ensure_writer_lock(&lock)?;
    let name = catalog
        .db_path()
        .file_stem()
        .and_then(|n| n.to_str())
        .context("Invalid backup name")?;
    let unlocked = recipients::unlock(catalog, words, name)?;
    search_unlocked(catalog, lock, &unlocked, &[]).await
}

pub(crate) async fn search_unlocked(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    unlocked: &recipients::Unlocked,
    excluded: &[String],
) -> Result<LossSearch> {
    catalog.ensure_writer_lock(&lock)?;
    let reader = restore::reader_of(unlocked);
    let (scratch, _) = super::scratch_for(true, None, catalog.db_path())?;
    let work = Arc::new(PackPlan::new(&scratch, catalog));
    work.with(PackWork::begin_search)?;
    let search = Search {
        lock: lock.clone(),
        catalog,
        reader,
        keys: PackKeys::new(reader.recipient),
        work: work.clone(),
        scratch,
    };
    let mut sites = Vec::new();
    let mut admitted = Vec::new();
    let mut outputs = salvage::Outputs::default();
    let mut skipped = Vec::new();
    let mut incomplete = false;
    for dest in catalog.destinations()? {
        if dest.kind == crate::storage::DestinationKind::Detached && excluded.contains(&dest.target)
        {
            skipped.push(dest.target);
            continue;
        }
        let mut site = SearchedSite {
            id: dest.id,
            label: dest.display_label(),
            ..SearchedSite::default()
        };
        match Box::pin(format1::admit(catalog, lock.clone(), &dest)).await {
            Ok(place) => {
                let store = match place.store {
                    Store::Local(disk) => Store::Local(disk.for_loss_search()),
                    remote @ Store::S3(_) => remote,
                };
                match search.inventory(&store).await {
                    Ok(count) => site.undescribed = Some(count),
                    Err(err) => {
                        incomplete = true;
                        site.reason = Some(format!("Pack listing did not finish: {err:#}"));
                    }
                }
                admitted.push((sites.len(), store));
                outputs.sites.push_back(dest);
            }
            Err(err) => {
                incomplete = true;
                site.reason = Some(if dest.kind == crate::storage::DestinationKind::Detached {
                    format!(
                        "Detached destination: {}",
                        crate::utils::format::escaped_text(&dest.target)
                    )
                } else {
                    format!("Cannot check destination: {err:#}")
                });
            }
        }
        sites.push(site);
    }
    for (index, store) in admitted {
        let site = sites.get_mut(index).context("Missing search destination")?;
        Box::pin(search.inspect(&store, site, &mut outputs)).await?;
        site.finish_failures();
        if outputs.failure.is_some() {
            incomplete = true;
            break;
        }
    }
    Box::pin(search.save(&mut outputs)).await?;
    Ok(LossSearch {
        unmapped: work.with(|db| db.unmapped(false))?,
        accepted_unmapped: work.with(|db| db.unmapped(true))?,
        saved: outputs.saved,
        save_failure: outputs.failure,
        excluded: skipped,
        work,
        incomplete: incomplete || sites.is_empty(),
        sites,
    })
}

impl Search<'_> {
    async fn inventory(&self, store: &Store) -> Result<u64> {
        let work = self.work.clone();
        let known = move |hash| work.with(|db| db.describes(hash));
        match store {
            Store::Local(disk) => disk.undescribed_packs(known).await,
            Store::S3(bucket) => bucket.undescribed_packs(known).await,
        }
    }

    async fn inspect(
        &self,
        store: &Store,
        site: &mut SearchedSite,
        outputs: &mut salvage::Outputs,
    ) -> Result<()> {
        let mut after = 0;
        let mut failures = 0;
        loop {
            let page = self.work.with(|db| db.search_packs(after))?;
            if page.is_empty() {
                return Ok(());
            }
            for pack in page {
                after = pack.id;
                let entries = self.work.with(|db| db.search_entries(pack.id))?;
                if entries.is_empty() {
                    continue;
                }
                site.places += 1;
                if self.place(store, site, &pack, &entries).await? {
                    failures = 0;
                } else {
                    failures += 1;
                }
                // A read failure says nothing about creating a new pack. Still
                // prefer any other destination for the only new copy.
                if failures == 8 {
                    outputs.put_last(site.id);
                }
                if failures == 8
                    || self.work.with(PackWork::staged_bytes)? >= crate::format1::pack::PACK_TARGET
                {
                    Box::pin(self.save(outputs)).await?;
                }
                if failures == 8 || outputs.failure.is_some() {
                    self.work.with(|db| db.unsearched(after))?;
                    return Ok(());
                }
            }
        }
    }

    async fn place(
        &self,
        store: &Store,
        site: &mut SearchedSite,
        pack: &PackSource,
        entries: &[SearchEntry],
    ) -> Result<bool> {
        let mut trouble = None;
        let current = match read_pack_evidence(store, pack.hash, pack.len, &self.scratch).await? {
            PackEvidence::Intact(blob) | PackEvidence::Damaged(blob) => {
                self.inspect_bytes(&blob, 0, entries, site)?;
                Some(blob.digest())
            }
            PackEvidence::Gone => {
                site.absent += 1;
                None
            }
            PackEvidence::Unread(err) => {
                let sector = matches!(store, Store::Local(_)) && bad_sector(&err);
                self.try_ranges(store, pack, entries, site).await?;
                if sector {
                    let file = store.object_name(&ObjectKey::Pack(pack.hash, pack.len));
                    site.failed(pack,&format!("{err:#}. Save as much of the disk as possible before moving {file} aside by hand, then search again."));
                    return Ok(false);
                }
                trouble = Some(err);
                None
            }
        };
        if let Store::S3(bucket) = store {
            let mut entries = self.work.with(|db| db.search_entries(pack.id))?;
            if entries.is_empty() {
                if let Some(err) = &trouble {
                    site.failed(pack, &format!("{err:#}"));
                }
                return Ok(trouble.is_none());
            }
            self.work.with(PackWork::start_versions)?;
            let key = ObjectKey::Pack(pack.hash, pack.len);
            let result = bucket
                .pack_history(
                    &key,
                    current,
                    |id| self.work.with(|db| db.first_version(id)),
                    |version| {
                        if let Some(blob) = version {
                            site.versions += 1;
                            self.inspect_bytes(&blob, 0, &entries, site)?;
                            entries = self.work.with(|db| db.search_entries(pack.id))?;
                        } else {
                            site.markers += 1;
                        }
                        Ok(entries.is_empty())
                    },
                )
                .await;
            match result {
                Err(err) => {
                    trouble.get_or_insert(err);
                }
                Ok(true) => site.histories += 1,
                Ok(false) => return Ok(true),
            }
        }
        if let Some(err) = trouble {
            site.failed(pack, &format!("{err:#}"));
            self.work
                .with(|db| entries.iter().try_for_each(|e| db.uncertain_chunk(e.chunk)))?;
            return Ok(false);
        }
        Ok(true)
    }

    // A read failure outside an encoding need not stop us recovering it.
    // Only a complete extent can settle a disk read error for that encoding.
    async fn try_ranges(
        &self,
        store: &Store,
        pack: &PackSource,
        entries: &[SearchEntry],
        site: &mut SearchedSite,
    ) -> Result<()> {
        let key = ObjectKey::Pack(pack.hash, pack.len);
        let mut rest = entries;
        while let Some(entry) = rest.first() {
            let extent = entry.offset..entry.offset + entry.digest.len;
            let range = crate::format1::pack::round_range(&extent, pack.len);
            let count = rest
                .iter()
                .take_while(|e| e.offset + e.digest.len <= range.end)
                .count();
            anyhow::ensure!(count > 0, "Chunk lies outside the recorded pack");
            let (group, remaining) = rest.split_at(count);
            let blocks =
                crate::engine::pack::repack::read_blocks(store, &key, &range, &self.scratch)
                    .await?;
            if let Ok(blob) = &blocks {
                self.inspect_bytes(blob, range.start, group, site)?;
            }
            if let Store::Local(disk) = store {
                for e in group {
                    let exact = e.offset..e.offset + e.digest.len;
                    if blocks
                        .as_ref()
                        .is_ok_and(|b| range.start + b.digest().len >= exact.end)
                    {
                        continue;
                    }
                    match crate::engine::pack::repack::read_blocks(
                        disk,
                        &key,
                        &exact,
                        &self.scratch,
                    )
                    .await?
                    {
                        Ok(blob) if blob.digest().len == e.digest.len => {
                            self.inspect_bytes(&blob, e.offset, std::slice::from_ref(e), site)?;
                        }
                        _ => self.work.with(|db| db.uncertain_chunk(e.chunk))?,
                    }
                }
            }
            rest = remaining;
        }
        Ok(())
    }
}

#[test]
fn pack_diagnostics_bound_names_and_count_the_rest() {
    let mut site = SearchedSite::default();
    for n in 1_u8..=23 {
        let pack = PackSource {
            id: i64::from(n),
            hash: crate::storage::PackHash::from_bytes([n; 32]),
            len: 1024,
        };
        site.failed(&pack, "unreadable");
    }
    site.finish_failures();
    let reason = site.reason.unwrap_or_default();
    for n in 1_u8..=23 {
        assert_eq!(reason.contains(&hex::encode([n; 32])), n <= 20);
    }
    assert!(reason.contains("3 more packs"));
}
