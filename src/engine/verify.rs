//! Verify (and optionally repair) that every content blob the catalog references
//! is held by each destination.
//!
//! A pack catalog is checked by recorded pack copy, and by the owed chunks
//! with no counted copy at each readable destination. The catalog's manifest,
//! pack map, and key wrap checks run before checking pack destinations.
//! Both layouts check that the catalog's entry histories do not overlap.
//! Pack repair records whole-pack losses and checks the bytes of every pack
//! it passes on. A recorded pack found without a copy record can be taken
//! in place. Chunks still owed can be sealed from sources of the latest
//! version under new keys, alongside any encodings still on record.
//!
//! `run` goes by what the catalog records when it decides what to upload, so if a
//! destination loses blobs neither notices. `verify` looks at the destinations:
//! - **check** (default): does each destination hold each content id? It holds
//!   one when the catalog records the copy and the blob is in place with the
//!   size on record. A blob that is there without a record (left by a run that
//!   was stopped between writing it and recording it, or by a destination that
//!   was removed and added again) is not counted.
//! - **`--deep`**: read each recorded copy and compare its bytes with the digest
//!   on record ([`BlobDigest`]: the length and the plain BLAKE3 of the sealed
//!   blob). That is a hash of ciphertext, so it needs no secret.
//! - **`--repair`**: supply the copies that are not held. If another destination
//!   holds the blob, **copy** it over (the recorded key opens it). If none does
//!   but one has the blob without a record of it, that copy is the one to work
//!   from: its bytes are those on record, so the recorded key opens it. It is
//!   written again where it is, like any copy, and counts from then on.
//!   Otherwise **re-seal** the content from the source file (fresh key → write to a
//!   destination → record the key and the digest together with that copy → the
//!   others). If there is no copy and no source, it is reported as
//!   unrecoverable.
//!
//! A copy is passed on only when its bytes are those on record: the copy a
//! repair works from is always read and compared, with or without `--deep`. One
//! that is not the blob on record is damaged; it stops counting like one that
//! is gone, and is written again from a good one.
//!
//! A repair records what it finds and does as it goes, so that a repair that is
//! stopped half way leaves the catalog right about what it got to: a recorded
//! copy that is gone stops counting before anything is tried about it (which
//! takes the versions that need it off what the destination holds, and their
//! seals there), and each copy that is written counts from then on, before the
//! next one is written. A repair goes through the contents a page at a time;
//! as each page is done it marks the copies it found in place there as
//! verified, and at its end it records the versions that each destination now
//! holds in full; a repair that was stopped leaves that to the next one. A destination
//! comes to hold more versions only by a repair that got an answer there for
//! every blob.
//!
//! A repair admits each destination first (its disk mounted, its marker the
//! one on record, its heads not behind what the catalog knows): one that is
//! refused is not looked at or written to, its copies stay on record with
//! their keys, and the repair fails.
//!
//! A recorded copy that cannot be looked at or read now (a permission, an I/O
//! error) is not known to be gone: its record stays, the blob is not sealed
//! again while such a copy may still be good, and the report names the trouble
//! (`VerifyReport::troubles`), which makes the command fail. Neither that nor a
//! destination that does not take a blob stops the check of the other blobs.
//!
//! A check takes no lock, so a run or a repair can go on while it does. Each
//! page of contents is the catalog as it was when the page was read; a
//! content that is found lacking is read again, and checked once more when
//! its record changed meanwhile (stored again, under a new key). The catalogs
//! published at the destinations are looked at once every content was
//! checked, as they are credited then, and whether the latest version can be
//! recovered from there alone is told as the catalog is then: a version that
//! a run completed meanwhile is the latest one by then. A check during which
//! a version was completed cannot tell whether that version is whole, nor
//! one during which a repair recorded a copy lost (`losses` in the catalog)
//! whether it found that copy in place, nor one during which a destination
//! was added, removed or replaced anything of that destination: it fails,
//! saying so.
//!
//! The content that every destination is to hold is that of the versions, old
//! ones included. Content that is on record and that no version has (a run
//! stored it and was stopped before it recorded its version) is owed to no
//! restore: nothing is missing where a destination lacks it, and it is neither
//! copied nor sealed again. Its recorded copies are looked at all the same, for
//! the run that finds the content again goes by them: one that is gone is
//! reported (`VerifyReport::unused_missing`), and a repair records it as lost,
//! so that run stores the content again.
//!
//! Without `--deep`, "in place" is a check that a blob of the right size is
//! there, not of what is in it: a copy whose bytes changed and whose size did
//! not is found by `--deep`, or by a repair that has to work from it.
//!
//! A repair writes to the catalog and the destinations, so it works under the
//! backup's lock like `run` does; a check alone only reads and needs no lock.

use crate::{
    db::sqlite::{ContentToCheck, CopyState, Destination, Layout, SqliteCatalog},
    engine::{
        destination,
        lock::CatalogLock,
        publish::{Outlet, Publisher, Troubles, publish, resume},
        run::{NamingKey, is_plain_source_file, scan_worker_count},
        seal::{Sealed, Sealing, Source},
        wkey::Keys,
        write::{FreshKey, Place, Recorder, Wrote, propose, reconcile_writes, write_blob},
    },
    storage::{
        BlobCopy, BlobId, BlobStore, Generation, Namespace, ObjectKey, Store, check_blob,
        check_object, read_blob,
        spool::{Scratch, Spooled},
    },
    utils::{
        hash::{BlobDigest, ContentId},
        tag::CatalogKey,
    },
};
use anyhow::{Result, anyhow};
use futures::stream::{FuturesUnordered, StreamExt};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
};
use x25519_dalek::PublicKey;

mod packs;

pub struct VerifyReport {
    pub destinations: usize,
    pub content_ids: usize,
    pub pack_copies: Option<PackCopiesChecked>,
    /// (content, destination) pairs where the destination does not hold the
    /// blob: it is not there, it is there without a record of it, or what is
    /// there is not the blob on record. For packs, this counts (chunk,
    /// destination) pairs owed to a version with no counted copy.
    pub missing: usize,
    /// Recorded copies of content that no version has, which are gone or
    /// damaged. Nothing is missing by that; but a run that finds the content
    /// again goes by the record, so a repair drops it.
    pub unused_missing: usize,
    /// How many missing blob or pack copies have another size or other bytes.
    pub damaged: usize,
    /// Contents that a repair found in a copy that was in place without a
    /// record, when no recorded copy could be used: its bytes are those of the
    /// blob on record, and the copies are written from it. For packs, this
    /// counts the destination copies made from unrecorded packs.
    pub from_unrecorded: usize,
    pub repaired_by_copy: usize,
    pub repaired_by_reseal: usize,
    /// Content ids still missing after repair. For packs, these are contents
    /// with chunks still owed at a checked destination.
    pub unrecoverable: Sample,
    /// The destinations where the catalog published there that seals their
    /// versions (or its head) is gone or damaged, or (for a check) where no
    /// catalog published there seals the latest version, in words: what was
    /// backed up last cannot be recovered from there alone. A repair takes the seals
    /// off and publishes the catalog there again; what is in here after a
    /// repair is what it could not publish again.
    pub lost_catalogs: Vec<String>,
    /// The destinations where a repair found the published catalog gone or
    /// damaged and published it again, in words.
    pub republished: Vec<String>,
    /// What could not be looked at, read or written at a destination, in words.
    /// The copies concerned are on record as they were; everything else was
    /// checked (and repaired) all the same. A command that has any has failed.
    pub troubles: Sample,
}

/// Copy counts for a pack catalog.
#[derive(Default)]
pub struct PackCopiesChecked {
    pub checked: usize,
    pub missing: usize,
}

/// What a report keeps of a list that can be as long as the backup (a
/// destination that cannot be read gives a trouble for every blob): how many
/// there are, and the first [`Sample::KEPT`] of them in order, so that what
/// is held does not grow with the backup and what is told does not depend on
/// the order the checks completed in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    total: usize,
    kept: Vec<String>,
}

impl Sample {
    /// How many are kept.
    pub const KEPT: usize = 100;

    /// Count `item`, and keep it if it is among the first.
    pub fn push(&mut self, item: String) {
        self.total += 1;
        let at = self.kept.partition_point(|kept| *kept <= item);
        if at < Self::KEPT {
            self.kept.insert(at, item);
            self.kept.truncate(Self::KEPT);
        }
    }

    fn merge(&mut self, sample: Self) {
        self.total += sample.more();
        self.extend(sample.kept);
    }

    /// How many there are, kept or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.total
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// The ones kept, in order.
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.kept
    }

    /// How many there are beyond the ones kept.
    #[must_use]
    pub fn more(&self) -> usize {
        self.total.saturating_sub(self.kept.len())
    }

    /// The ones kept, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, String> {
        self.kept.iter()
    }
}

impl Extend<String> for Sample {
    fn extend<I: IntoIterator<Item = String>>(&mut self, items: I) {
        for item in items {
            self.push(item);
        }
    }
}

impl From<Vec<String>> for Sample {
    fn from(items: Vec<String>) -> Self {
        let mut sample = Self::default();
        sample.extend(items);
        sample
    }
}

impl<'a> IntoIterator for &'a Sample {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.kept.iter()
    }
}

/// A sample that has kept everything it counted is equal to the list of
/// them in order.
impl PartialEq<Vec<String>> for Sample {
    fn eq(&self, other: &Vec<String>) -> bool {
        self.total == other.len() && self.kept == *other
    }
}

impl VerifyReport {
    /// The report of a check that has found nothing yet.
    fn of(destinations: usize, content_ids: usize) -> Self {
        Self {
            destinations,
            content_ids,
            pack_copies: None,
            missing: 0,
            unused_missing: 0,
            damaged: 0,
            from_unrecorded: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Sample::default(),
            lost_catalogs: Vec::new(),
            republished: Vec::new(),
            troubles: Sample::default(),
        }
    }

    /// Add what the check of one content id found and did.
    fn add(&mut self, outcome: &mut ContentOutcome) {
        self.missing += outcome.missing;
        self.unused_missing += outcome.unused_missing;
        self.damaged += outcome.damaged;
        self.from_unrecorded += outcome.from_unrecorded;
        self.repaired_by_copy += outcome.repaired_by_copy;
        self.repaired_by_reseal += outcome.repaired_by_reseal;
        self.unrecoverable.extend(outcome.unrecoverable.take());
        self.troubles.extend(outcome.troubles.drain(..));
    }
}

/// Verify a backup's destinations, repairing missing blobs when `repair` brings
/// the backup's lock.
///
/// `keys` are needed only by a repair: the naming key re-seals from source (it
/// verifies the source still matches the content id), the catalog key
/// authenticates the destinations; pass `None` for a check.
///
/// A repair writes, so it is given the lock it works under. Each step that puts
/// a blob in place holds a share of it until the blob is there, so the lock is
/// not free while something of the repair still writes, also when the caller
/// stops waiting for the report.
///
/// # Errors
/// Returns an error if the backup is missing, the lock is not this backup's, or a
/// destination/catalog op fails.
pub async fn verify(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
    keys: Option<Keys>,
) -> Result<VerifyReport> {
    verify_to(config_dir, name, repair, keys, Depth::Size, None).await
}

/// How far a check looks at a copy that is in place.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Depth {
    /// Its size, which the destination gives without reading the copy.
    Size,
    /// Its bytes: every recorded copy is read and compared with the digest on
    /// record.
    Bytes,
}

/// [`verify`], looking at each copy as far as `depth` says.
///
/// # Errors
/// Returns an error if the backup is missing, the lock is not this backup's, or a
/// destination/catalog op fails.
pub async fn verify_to(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
    keys: Option<Keys>,
    depth: Depth,
    temp_dir: Option<&Path>,
) -> Result<VerifyReport> {
    // Absolute, as the lock is: a repair works on the backup the lock was taken
    // for, wherever the working directory goes meanwhile.
    let config_dir = std::path::absolute(config_dir)?;
    let (catalog, lock) = open_catalog(&config_dir, name, repair)?;
    let repair = lock.is_some();
    let layout = checked_layout(catalog.clone()).await?;

    // Told before anything is recorded: a temporary directory that a repair
    // cannot use.
    let scratch = scratch_for(repair, temp_dir.unwrap_or(&config_dir))?;
    // Read once: the destinations a check looks at are those it compares
    // with the destinations at its end.
    let configured = catalog.destinations()?;
    let (stores, unopened) = usable_stores(&catalog, &configured, lock.as_ref())?;
    let (stores, mut refused) = admit_for(repair, keys.as_ref(), &catalog, stores).await?;
    refused.extend(unopened);
    let recorder = lock
        .as_ref()
        .map(|lock| Recorder::new(catalog.clone(), lock.clone()));
    // The published catalogs of the destinations that were refused for what
    // they hold (their marker is their own) are looked at all the same: a
    // head or a catalog that is gone there is no credit of theirs any more.
    let (refused, identified) = Refusal::split(refused);
    // A repair looks at them first, so that it publishes again where one is
    // lost; nothing else writes meanwhile. A check looks at them last, with
    // the catalog as it is then (see the module doc).
    let lost = if repair {
        check_published(
            &catalog,
            recorder.as_ref(),
            stores.iter().chain(&identified),
            depth,
        )
        .await?
    } else {
        Published::default()
    };

    let public_key = catalog.public_key()?;
    // What a run or a repair that was stopped left of its writes is told
    // first: a blob that it put in place whole counts (and keeps its key).
    // So are the publications that were left pending.
    let publisher = recorder
        .as_ref()
        .zip(keys.as_ref())
        .map(|(recorder, keys)| Publisher {
            recorder,
            config_dir: &config_dir,
            name,
            key: &keys.catalog_key,
            public_key,
            scratch: &scratch,
        });
    let mut report = VerifyReport::of(stores.len() + refused.len(), 0);
    let (reconciled, resumed) = match &publisher {
        Some(publisher) => ready_stores(publisher, &stores, &mut report.troubles).await?,
        None => (Vec::new(), Vec::new()),
    };

    report.troubles.extend(refused);
    let mut unresolved = HashSet::new();
    for (dest_id, trouble) in reconciled {
        report.troubles.push(trouble);
        unresolved.insert(dest_id);
    }
    report.troubles.extend(lost.troubles);
    let lost = lost.lost;
    let repairing = keys
        .as_ref()
        .zip(recorder.as_ref())
        .map(|(keys, recorder)| Repair {
            catalog: &catalog,
            recorder,
            public_key,
            naming_key: &keys.naming_key,
            scratch: &scratch,
        });
    // What the catalog was when a check began to go through the contents.
    let began = (!repair)
        .then(|| Began::of(&catalog, &configured))
        .transpose()?;
    let failure = check_contents(
        (&catalog, layout),
        depth,
        &stores,
        repairing,
        &mut report,
        &mut unresolved,
        &config_dir.join(format!("{name}-repair-skipped_files.log")),
    )
    .await?;
    if let Some(began) = &began {
        // What a check tells is lacking: the published catalogs as they are
        // credited once it has gone through the contents, and the latest
        // version by then. A repair tells what it could not put right.
        published_last(
            &catalog,
            (&stores, stores.iter().chain(&identified)),
            depth,
            began,
            &mut report,
        )
        .await?;
    }

    if let Some(lock) = lock {
        let stores = if failure.is_none() {
            stores.as_slice()
        } else {
            &[]
        };
        hold_checked(lock, catalog, stores, &unresolved).await?;
    }
    if let Some(err) = failure {
        return Err(err);
    }
    if let Some(publisher) = &publisher {
        publish_repair(publisher, &stores, resumed, lost, &mut report).await?;
    }

    Ok(report)
}

async fn checked_layout(catalog: SqliteCatalog) -> Result<Layout> {
    tokio::task::spawn_blocking(move || catalog.check()).await?
}

/// How many contents a check takes from the catalog at a time. The tests
/// take two, so that every check goes through several pages.
#[cfg(not(test))]
const CONTENTS_PAGE: usize = 4096;
#[cfg(test)]
const CONTENTS_PAGE: usize = 2;

/// Dispatch the copy check using the layout stored in the catalog.
async fn check_contents(
    (catalog, layout): (&SqliteCatalog, Layout),
    depth: Depth,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
    report: &mut VerifyReport,
    unresolved: &mut HashSet<i64>,
    skipped_log: &Path,
) -> Result<Option<anyhow::Error>> {
    match layout {
        Layout::Blobs => check_blobs(catalog, depth, stores, repair, report, unresolved).await,
        Layout::Packs => {
            if let Some(repair) = repair {
                packs::repair(repair, depth, stores, report, unresolved, skipped_log).await?;
            } else {
                packs::check(catalog, depth, stores, report).await?;
            }
            Ok(None)
        }
    }
}

/// Check (and, with `repair`, repair) every content that `catalog` has at
/// `stores`, as far as `depth` says, into `report`; the destinations where an
/// answer was not got for every blob go into `unresolved`. Gives the first
/// failure of a check.
///
/// The contents are taken from the catalog a page at a time
/// ([`SqliteCatalog::contents_page`]), so what is held does not grow with the
/// size of the backup; a repair records the copies of a page that it found in
/// place (in one transaction) once the page is done, also when a check of it
/// failed.
///
/// The contents of a page are independent, so they are checked concurrently
/// with a bounded pool, the same bound the upload phase uses. The work is
/// dominated by looks at the destinations (one per destination per blob),
/// which are I/O-bound; overlapping them is an order of magnitude faster than
/// awaiting one at a time, especially on networked destinations. Repairs
/// touch only their own blob file and catalog rows, so distinct ids never
/// race.
///
/// A destination that cannot be looked at, read or written to for one blob
/// is noted (`troubles`) and stops nothing: the other blobs are checked and
/// repaired all the same. A check fails when the catalog cannot be written.
/// Every check that was started is waited for, also after one has failed: a
/// check that is dropped half way leaves its last write to finish on its own,
/// after the lock is gone. Once one has failed, no further check is started.
///
/// # Errors
/// Returns an error if the catalog cannot be read, or the copies found in
/// place cannot be recorded.
async fn check_blobs(
    catalog: &SqliteCatalog,
    depth: Depth,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
    report: &mut VerifyReport,
    unresolved: &mut HashSet<i64>,
) -> Result<Option<anyhow::Error>> {
    // A repair seals a lost blob again from its source files: those of the
    // latest version. A check needs none.
    let sources_at = match repair {
        Some(_) => catalog.latest_version()?,
        None => None,
    };
    let worker_count = scan_worker_count();
    let mut failure = None;
    let mut after = i64::MIN;
    loop {
        let (page, next) = catalog.contents_page(after, CONTENTS_PAGE, sources_at)?;
        report.content_ids += page.len();
        let mut taken = Taken {
            report: &mut *report,
            verified: Vec::new(),
            unresolved: &mut *unresolved,
            failure: &mut failure,
        };
        // What a check found lacking, until the page is read again.
        let mut lacking = Vec::new();
        let mut contents = page.iter();
        let mut running = FuturesUnordered::new();
        loop {
            while taken.failure.is_none() && running.len() < worker_count {
                let Some(content) = contents.next() else {
                    break;
                };
                running.push(async move {
                    let outcome = check_content(as_checked(content, depth), stores, repair).await;
                    (content, outcome)
                });
            }
            let Some((content, outcome)) = running.next().await else {
                break;
            };
            if repair.is_none() && outcome.lacks() {
                lacking.push((content, outcome));
            } else {
                taken.take(outcome);
            }
        }
        if !lacking.is_empty() {
            for outcome in check_again(catalog, after, lacking, depth, stores).await {
                taken.take(outcome);
            }
        }
        let verified = taken.verified;
        if let Some(repair) = repair
            && !verified.is_empty()
        {
            repair
                .recorder
                .call(move |records| records.record_copy_states(&verified))
                .await?;
        }
        match next {
            Some(last) if failure.is_none() => after = last,
            _ => return Ok(failure),
        }
    }
}

/// Where the outcomes of the contents of a page go.
struct Taken<'a> {
    report: &'a mut VerifyReport,
    /// The copies a repair found in place, to be recorded with the page.
    verified: Vec<(ContentId, i64, CopyState)>,
    unresolved: &'a mut HashSet<i64>,
    /// The first failure, the one reported.
    failure: &'a mut Option<anyhow::Error>,
}

impl Taken<'_> {
    fn take(&mut self, mut outcome: ContentOutcome) {
        self.report.add(&mut outcome);
        self.verified.extend(outcome.verified);
        self.unresolved.extend(outcome.unresolved);
        if let Some(err) = outcome.failure {
            self.failure.get_or_insert(err);
        }
    }
}

/// A content of a page as it is checked.
fn as_checked(content: &ContentToCheck, depth: Depth) -> Content<'_> {
    Content {
        id: &content.id,
        holders: &content.holders,
        owed: content.owed,
        digest: content.digest,
        depth,
        sources: &content.sources,
    }
}

/// The outcomes of the contents of the page after `after` that a check
/// found lacking (`lacking`), once the page is read again.
///
/// A check takes no lock: a repair or a run may store a content again while
/// it is checked, under a new key once no copy of it was on record. So the
/// page is read again (once, however many it found lacking), and a content
/// whose record changed meanwhile is checked once more, as it is on record
/// now: a copy of the new blob is not taken for a damaged copy of the old
/// one. One that is not to be checked any more has nothing to tell. When the
/// page cannot be read again, what was found stands.
async fn check_again(
    catalog: &SqliteCatalog,
    after: i64,
    lacking: Vec<(&ContentToCheck, ContentOutcome)>,
    depth: Depth,
    stores: &[Dest],
) -> Vec<ContentOutcome> {
    let Ok((page, _)) = catalog.contents_page(after, CONTENTS_PAGE, None) else {
        return lacking.into_iter().map(|(_, outcome)| outcome).collect();
    };
    let mut outcomes = Vec::with_capacity(lacking.len());
    for (content, outcome) in lacking {
        // The page is in the order of the file ids.
        let found = page
            .binary_search_by_key(&content.file_id, |now| now.file_id)
            .ok()
            .and_then(|at| page.get(at));
        match found {
            Some(now)
                if (now.digest, &now.holders, now.owed)
                    != (content.digest, &content.holders, content.owed) =>
            {
                outcomes.push(check_content(as_checked(now, depth), stores, None).await);
            }
            Some(_) => outcomes.push(outcome),
            None => {}
        }
    }
    outcomes
}

/// Where a repair keeps the blobs it passes on while they are too long for
/// memory: `temp_dir`, which is told before anything is repaired when it
/// cannot be used. A check keeps none.
fn scratch_for(repair: bool, temp_dir: &Path) -> Result<Scratch> {
    Ok(if repair {
        Scratch::ready(std::path::absolute(temp_dir)?)?
    } else {
        Scratch::new(temp_dir)
    })
}

/// Record, once every check of a repair is done, the versions that a
/// destination now holds in full (also the ones an earlier repair completed
/// and did not get to record), but only at the destinations in `checked`,
/// where this repair got an answer for every blob: a destination where a copy
/// could not be looked at, read or written holds no more versions on the
/// strength of records that were not confirmed, and after a check that failed
/// nothing was confirmed for the blobs that were not checked.
async fn hold_checked(
    lock: Arc<CatalogLock>,
    catalog: SqliteCatalog,
    stores: &[Dest],
    unresolved: &HashSet<i64>,
) -> Result<()> {
    let checked: Vec<i64> = stores
        .iter()
        .map(|dest| dest.id)
        .filter(|dest_id| !unresolved.contains(dest_id))
        .collect();
    tokio::task::spawn_blocking(move || {
        // The transaction goes through on this thread even when the caller no
        // longer waits for the report.
        let _lock = lock;
        catalog.hold_complete_versions(&checked)
    })
    .await?
}

/// A store for each destination that has a backend (a path; S3 is not wired
/// yet). With the lock of a repair, each write holds a share of it.
/// Open the catalog of the backup `name`: to write it when a repair is given
/// the backup's `lock`, and only to read it otherwise, so that a check works
/// also on a catalog that cannot be written.
fn open_catalog(
    config_dir: &Path,
    name: &str,
    lock: Option<CatalogLock>,
) -> Result<(SqliteCatalog, Option<Arc<CatalogLock>>)> {
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    let Some(lock) = lock else {
        return Ok((SqliteCatalog::open_to_read(&db_file)?, None));
    };
    lock.ensure_covers(config_dir, name)?;
    Ok((SqliteCatalog::open(&db_file)?, Some(Arc::new(lock))))
}

/// The stores a command works with, and why the others were refused: a repair
/// admits each destination before it trusts what is on record of it, let
/// alone writes there; one that is refused is not looked at, its copies stay
/// on record as they are, and the repair fails. A check admits none.
async fn admit_for(
    repair: bool,
    keys: Option<&Keys>,
    catalog: &SqliteCatalog,
    stores: Vec<Dest>,
) -> Result<(Vec<Dest>, Vec<Refusal>)> {
    match (repair, keys) {
        (false, _) => Ok((stores, Vec::new())),
        (true, Some(keys)) => admit_stores(catalog, stores, &keys.catalog_key).await,
        (true, None) => Err(anyhow!("A repair needs the keys of the backup")),
    }
}

/// A destination whose published catalog or head is gone or damaged.
struct Lost {
    dest_id: i64,
    /// The generation of the publication whose credit it had.
    generation: u64,
    /// What is lost, in words.
    what: String,
}

impl Refusal {
    /// Why each was refused, and the destinations of those that were refused
    /// for what they hold.
    fn split(refused: Vec<Self>) -> (Vec<String>, Vec<Dest>) {
        let mut identified = Vec::new();
        let why = refused
            .into_iter()
            .map(|refusal| {
                identified.extend(refusal.identified);
                refusal.why
            })
            .collect();
        (why, identified)
    }
}

/// What [`check_published`] found.
#[derive(Default)]
struct Published {
    /// The destinations whose published catalog or head is gone or damaged.
    lost: Vec<Lost>,
    /// What could not be looked at.
    troubles: Vec<String>,
    /// The credits that were looked at: each destination with the generation
    /// it had the credit of.
    credited: Vec<(i64, u64)>,
}

/// Each destination with the generation of the publication it has the
/// credit of.
fn credits(catalog: &SqliteCatalog) -> Result<Vec<(i64, u64)>> {
    Ok(catalog
        .credited_publications()?
        .into_iter()
        .map(|credited| (credited.dest_id, credited.generation))
        .collect())
}

/// Look at the catalog and the head, at each of `stores`, of the publication
/// the destination has the credit of, as far as `depth` says: one that is
/// gone or damaged is lost, and a repair (with its `recorder`) takes the
/// credit off, so that the versions are not sealed there and the destination
/// is owed a new publication. What cannot be looked at is a trouble, and the
/// credit stays. Only a look is taken, so a destination that a repair
/// refused is looked at too; what cannot be looked at there is told by its
/// refusal.
async fn check_published<'a>(
    catalog: &SqliteCatalog,
    recorder: Option<&Recorder>,
    stores: impl Iterator<Item = &'a Dest>,
    depth: Depth,
) -> Result<Published> {
    let head_len = u64::try_from(crate::engine::published::HEAD_LEN)?;
    let credited = catalog.credited_publications()?;
    let mut found = Published {
        credited: credited
            .iter()
            .map(|credited| (credited.dest_id, credited.generation))
            .collect(),
        ..Published::default()
    };
    for dest in stores {
        let Some(credited) = credited.iter().find(|credited| credited.dest_id == dest.id) else {
            continue;
        };
        let generation = Generation::new(credited.generation)?;
        let objects = [
            ("catalog", ObjectKey::Catalog(generation), credited.catalog),
            (
                "head",
                ObjectKey::Head(generation),
                BlobDigest {
                    len: head_len,
                    hash: credited.head,
                },
            ),
        ];
        let mut lost = None;
        for (what, key, digest) in objects {
            match look_at(&dest.store, &key, digest, depth).await? {
                BlobCopy::Blob(()) => {}
                BlobCopy::Gone => lost = lost.or(Some(format!("{what} {generation} is gone"))),
                BlobCopy::Damaged => {
                    lost = lost.or(Some(format!("{what} {generation} is damaged")));
                }
                BlobCopy::Unread(err) => found.troubles.push(format!(
                    "{}: cannot look at the published {what} {generation}: {err:#}",
                    dest.name
                )),
            }
        }
        let Some(lost) = lost else {
            continue;
        };
        if let Some(recorder) = recorder {
            let (dest_id, generation) = (credited.dest_id, credited.generation);
            recorder
                .call(move |records| records.withdraw_credit(dest_id, generation))
                .await?;
        }
        found.lost.push(Lost {
            dest_id: dest.id,
            generation: credited.generation,
            what: format!("{}: {lost}", dest.name),
        });
    }
    Ok(found)
}

/// How many times a check looks at the published catalogs when the credits
/// change while it looks.
const PUBLISHED_TRIES: usize = 3;

/// What a check tells at its end, into `report`: the published catalogs of
/// the destinations `(admitted, looked_at)` that are lost, and the admitted
/// ones where the latest version cannot be recovered from there alone.
///
/// A check takes no lock, so a run can publish while it looks: what it finds
/// counts only when the credits it looked at are still the credits once it
/// has applied the seal rule, the catalog as it was at one time. Otherwise it
/// looks again; when the credits keep changing, it cannot tell, and says so.
/// And what the check found of the contents is of the catalog as it `began`:
/// a version that a run completed after that may have content the check did
/// not get to, a copy that a repair recorded lost meanwhile may be one the
/// check found in place, and a destination added or replaced meanwhile was
/// not looked at. Nothing it says stands for those, and it says so.
async fn published_last<'a>(
    catalog: &SqliteCatalog,
    (admitted, looked_at): (&[Dest], impl Iterator<Item = &'a Dest> + Clone),
    depth: Depth,
    began: &Began,
    report: &mut VerifyReport,
) -> Result<()> {
    let mut settled = false;
    for _ in 0..PUBLISHED_TRIES {
        let found = check_published(catalog, None, looked_at.clone(), depth).await?;
        let credited = found.credited;
        let lacking = unpublished(catalog, admitted, found.lost)?;
        if credits(catalog)? == credited {
            report.troubles.extend(found.troubles);
            report.lost_catalogs = lacking;
            settled = true;
            break;
        }
    }
    if !settled {
        report.troubles.push(
            "the catalogs published at the destinations changed while they were looked at: \
             check again once no run is publishing"
                .to_string(),
        );
    }
    let now = Began::of(catalog, &catalog.destinations()?)?;
    if let Some(latest) = now.latest
        && began.latest != Some(latest)
    {
        report.troubles.push(format!(
            "version {latest} was completed while the check went through the contents: check \
             again once no run is going on"
        ));
    }
    if now.destinations != began.destinations {
        report
            .troubles
            .push("the destinations were changed while the check went on: check again".to_string());
    }
    if now.losses != began.losses {
        report.troubles.push(
            "a copy on record was recorded lost while the check went on: check again once no \
             repair is going on"
                .to_string(),
        );
    }
    Ok(())
}

/// What the catalog is when a check begins to go through the contents, as
/// far as what the check tells depends on it.
struct Began {
    /// The latest version.
    latest: Option<i64>,
    /// How many copies that counted were recorded lost by then.
    losses: i64,
    /// The destinations, each with the identity it was enrolled with.
    destinations: Vec<(i64, String, Option<[u8; 16]>)>,
}

impl Began {
    /// The catalog as it is now, with the destinations `configured` in it.
    fn of(catalog: &SqliteCatalog, configured: &[Destination]) -> Result<Self> {
        Ok(Self {
            latest: catalog.latest_version()?,
            losses: catalog.losses()?,
            destinations: configured
                .iter()
                .map(|dest| (dest.id, dest.label(), dest.ident))
                .collect(),
        })
    }
}

/// What a check found lacking of the published catalogs at `stores`: the
/// catalogs and heads that are `lost`, and the destinations where no catalog
/// published there seals the latest version (a publication there did not go
/// through, or one that was lost was not replaced): what was backed up last
/// cannot be recovered from there alone.
fn unpublished(catalog: &SqliteCatalog, stores: &[Dest], lost: Vec<Lost>) -> Result<Vec<String>> {
    let ids: Vec<i64> = stores.iter().map(|dest| dest.id).collect();
    let without = catalog.without_latest_catalog(&ids)?;
    let mut lacking: Vec<String> = stores
        .iter()
        .filter(|dest| {
            without.contains(&dest.id) && !lost.iter().any(|lost| lost.dest_id == dest.id)
        })
        .map(|dest| {
            format!(
                "{}: no catalog published there has the latest version, with the keys as they \
                 are now",
                dest.name
            )
        })
        .collect();
    lacking.extend(lost.into_iter().map(|lost| lost.what));
    lacking.sort();
    Ok(lacking)
}

/// What the object `key` at `store` is, against `digest`, as far as `depth`
/// says: by its size, or by its bytes.
async fn look_at<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
    depth: Depth,
) -> Result<BlobCopy<()>> {
    // A look of another size is read before it is believed (see
    // [`copy_at`]).
    Ok(match depth {
        Depth::Bytes => check_object(store, key, digest).await?,
        Depth::Size => match store.head(key).await {
            Ok(None) => BlobCopy::Gone,
            Ok(Some(meta)) if meta.size != digest.len => check_object(store, key, digest).await?,
            Ok(Some(_)) => BlobCopy::Blob(()),
            Err(err) => BlobCopy::Unread(err),
        },
    })
}

/// Publish what a repair changed at the admitted `stores`, and what one of
/// them is owed of earlier work; what could not be published is a trouble,
/// and so is what was left pending of an earlier publication (`resumed`) and
/// could not be taken up, where this one did not take its place. A catalog
/// that was `lost` at a destination is republished there if a newer
/// publication went through there since, and still lost otherwise.
async fn publish_repair(
    publisher: &Publisher<'_>,
    stores: &[Dest],
    resumed: Troubles,
    lost: Vec<Lost>,
    report: &mut VerifyReport,
) -> Result<()> {
    let outcome = publish(publisher, &outlets(stores)).await?;
    // Put right where a newer publication than the lost one went through,
    // the one taken up before the checks or this one.
    let credits = publisher.recorder.call(SqliteCatalog::destinations).await?;
    for lost in lost {
        let replaced = credits.iter().any(|destination| {
            destination.id == lost.dest_id
                && u64::try_from(destination.heads.acked_gen)
                    .is_ok_and(|acked| acked > lost.generation)
        });
        if replaced {
            report.republished.push(lost.what);
        } else {
            report.lost_catalogs.push(lost.what);
        }
    }
    let outstanding = outcome.outstanding(resumed);
    report.troubles.extend(
        outstanding
            .into_iter()
            .chain(outcome.troubles)
            .map(|(_, trouble)| trouble),
    );
    Ok(())
}

/// Make the admitted `stores` ready for a repair: what a run or a repair that
/// was stopped left of its writes is reconciled there, and the publications
/// pending there are taken up. Gives, by destination, which writes could not
/// be told, and why a pending publication could not be taken up.
async fn ready_stores(
    publisher: &Publisher<'_>,
    stores: &[Dest],
    conflicts: &mut Sample,
) -> Result<(Troubles, Troubles)> {
    let reconciled =
        reconcile_stores(publisher.recorder, stores, publisher.scratch, conflicts).await?;
    let resumed = resume(publisher, &outlets(stores)).await?;
    Ok((reconciled, resumed))
}

/// The admitted `stores`, as a publication reaches them.
fn outlets(stores: &[Dest]) -> Vec<Outlet<'_>> {
    stores
        .iter()
        .filter_map(|dest| {
            Some(Outlet {
                dest_id: dest.id,
                name: &dest.name,
                store: &dest.store,
                ident: dest.ident?,
                seen: dest.seen,
            })
        })
        .collect()
}

/// Reconcile, at the admitted `stores`, what a run or a repair that was
/// stopped left of its writes ([`reconcile_writes`]): what could not be told there.
async fn reconcile_stores(
    recorder: &Recorder,
    stores: &[Dest],
    scratch: &Scratch,
    conflicts: &mut Sample,
) -> Result<Vec<(i64, String)>> {
    let places: Vec<Place<'_>> = stores
        .iter()
        .map(|dest| Place {
            dest_id: dest.id,
            name: &dest.name,
            store: &dest.store,
        })
        .collect();
    reconcile_writes(
        recorder,
        &places,
        scratch,
        Some(&mut |why| conflicts.push(why)),
    )
    .await
}

/// A store for each destination at a place, and why each one whose store
/// cannot be opened (an S3 host that does not resolve) is not looked at: it
/// fails the check, it is not skipped. A detached destination has neither.
///
/// # Errors
/// Returns an error if the catalog's public key cannot be read, or no
/// destination can be looked at.
fn usable_stores(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    lock: Option<&Arc<CatalogLock>>,
) -> Result<(Vec<Dest>, Vec<Refusal>)> {
    let mut stores = Vec::new();
    let mut unopened = Vec::new();
    let namespace = Namespace::of(&catalog.public_key()?);
    for destination in configured {
        // What is at an S3 destination that was never enrolled is not known
        // to be the backup's: it is not looked at, not even by a check.
        if destination.kind == crate::storage::DestinationKind::S3 && destination.ident.is_none() {
            unopened.push(Refusal {
                identified: None,
                why: format!(
                    "{} was never enrolled (`backup edit` removes it and adds it again); \
                     nothing there was checked or repaired",
                    destination.label()
                ),
            });
            continue;
        }
        let store = match Store::open(destination.kind, &destination.target, &namespace) {
            Ok(Some(store)) => store,
            Ok(None) => {
                tracing::warn!("{}", crate::storage::skipped(&destination.label()));
                continue;
            }
            Err(err) => {
                unopened.push(Refusal {
                    identified: None,
                    why: format!(
                        "{}: {err:#}; nothing there was checked or repaired",
                        destination.label()
                    ),
                });
                continue;
            }
        };
        stores.push(Dest {
            id: destination.id,
            name: destination.label(),
            store: match lock {
                Some(lock) => store.holding(lock.clone()),
                None => store,
            },
            ident: destination.ident,
            seen: 0,
        });
    }
    if stores.is_empty() {
        let why: Vec<String> = unopened.into_iter().map(|refusal| refusal.why).collect();
        return Err(if why.is_empty() {
            anyhow!("no destination of the backup is at a place")
        } else {
            anyhow!(
                "no destination of the backup can be looked at: {}",
                why.join("; ")
            )
        });
    }

    Ok((stores, unopened))
}

/// The stores of the destinations that are admitted (see
/// [`destination::admit`]), each held to the namespace that was admitted, and
/// why each of the others was refused.
///
/// # Errors
/// Returns an error if the destinations cannot be read from the catalog.
async fn admit_stores(
    catalog: &SqliteCatalog,
    stores: Vec<Dest>,
    key: &CatalogKey,
) -> Result<(Vec<Dest>, Vec<Refusal>)> {
    let destinations = catalog.destinations()?;
    let (mut admitted, mut refused) = (Vec::new(), Vec::new());
    for dest in stores {
        let Some(destination) = destinations.iter().find(|known| known.id == dest.id) else {
            continue;
        };
        match destination::admit(catalog, destination, &dest.store, key).await {
            Ok(admission) => admitted.push(Dest {
                store: admission.store,
                seen: admission.seen,
                ..dest
            }),
            Err(err) => refused.push(Refusal {
                identified: destination::identified_store(&err).map(|store| Dest { store, ..dest }),
                why: format!("{err:#}; nothing there was checked or repaired"),
            }),
        }
    }
    Ok((admitted, refused))
}

/// A destination that a repair refused.
struct Refusal {
    /// When it holds its own marker (it is the destination on record, and
    /// what was refused is what it holds): the destination, its store held
    /// to the namespace in which the marker was found.
    identified: Option<Dest>,
    /// Why, in words.
    why: String,
}

/// A destination that can be checked.
struct Dest {
    id: i64,
    name: String,
    store: Store,
    /// The identity in its marker.
    ident: Option<[u8; 16]>,
    /// The highest generation found there when it was admitted.
    seen: u64,
}

/// One content id to check.
struct Content<'a> {
    id: &'a ContentId,
    /// The destinations (by id) recorded as holding its blob.
    holders: &'a [i64],
    /// Whether a version has this content, so that every destination is to
    /// hold its blob.
    owed: bool,
    /// The digest of the blob on record, which a copy is checked against.
    /// Content that was stored nowhere has none, and no copy on record.
    digest: Option<BlobDigest>,
    /// How far a copy that is in place is looked at.
    depth: Depth,
    /// The source files that had this content in the latest version.
    sources: &'a [PathBuf],
}

/// What a repair works with.
#[derive(Clone, Copy)]
struct Repair<'a> {
    catalog: &'a SqliteCatalog,
    /// Records the writes and the copies they make.
    recorder: &'a Recorder,
    public_key: PublicKey,
    naming_key: &'a NamingKey,
    /// Where a blob that is passed on is kept meanwhile.
    scratch: &'a Scratch,
}

/// What checking a single content id produced — folded into the [`VerifyReport`]
/// after all ids finish. Returning a value (rather than mutating shared state)
/// keeps the concurrent fan-out race-free.
#[derive(Default)]
struct ContentOutcome {
    missing: usize,
    unused_missing: usize,
    damaged: usize,
    from_unrecorded: usize,
    repaired_by_copy: usize,
    repaired_by_reseal: usize,
    unrecoverable: Option<String>,
    /// The copies a repair found in place, for the caller to mark verified:
    /// content id, destination, state. (What a repair finds gone and what it
    /// writes is recorded at once, not here.)
    verified: Vec<(ContentId, i64, CopyState)>,
    /// What could not be looked at, read or written at a destination. The check
    /// goes on past it; the copies concerned keep the record they had.
    troubles: Vec<String>,
    /// The destinations (by id) those troubles are about.
    unresolved: Vec<i64>,
    /// The error that ended the check or the repair of this content: the catalog
    /// could not be written. What was found and done before it is in the other
    /// fields, and in the catalog, all the same.
    failure: Option<anyhow::Error>,
}

impl ContentOutcome {
    /// Whether a copy was found lacking: gone or damaged.
    fn lacks(&self) -> bool {
        self.missing + self.unused_missing + self.damaged > 0
    }

    /// Note what could not be looked at, read or written at a destination.
    fn trouble(&mut self, dest: &Dest, trouble: String) {
        self.troubles.push(trouble);
        self.unresolved.push(dest.id);
    }
}

/// Check one content id across all destinations and, with `repair`, supply the
/// copies that are not held (copy from a destination that holds the blob, else
/// re-seal from source).
async fn check_content(
    content: Content<'_>,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
) -> ContentOutcome {
    let mut outcome = ContentOutcome::default();
    if let Err(err) = check_into(&mut outcome, content, stores, repair).await {
        outcome.failure = Some(err);
    }
    outcome
}

/// [`check_content`], with what it finds and does written to `outcome` and to
/// the catalog as it goes, so that an error keeps what came before it.
async fn check_into(
    outcome: &mut ContentOutcome,
    content: Content<'_>,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
) -> Result<()> {
    let Content {
        id,
        holders,
        owed,
        digest,
        depth,
        sources,
    } = content;
    let blob_id = BlobId::of(id);
    let look = Look {
        repair,
        content: *id,
        id: &blob_id,
        digest,
        depth,
    };
    if !owed {
        return check_unused(outcome, look, holders, stores).await;
    }

    let mut copies = look.at_all(outcome, holders, stores).await?;
    outcome.missing = copies.lacking.len();
    let Some(repair) = repair else {
        return Ok(());
    };

    let mut blob = working_copy(outcome, look, repair.scratch, stores, &mut copies).await?;
    if copies.lacking.is_empty() {
        return Ok(());
    }
    // Destinations without a record that could not be looked at: what they
    // have is not known, which matters only if nothing else gives the content.
    let mut unseen = Vec::new();
    if blob.is_none() {
        blob = unrecorded_blob(outcome, look, repair.scratch, stores, &copies, &mut unseen).await?;
    }
    // A copy that could not be looked at or read may still be good.
    let may_be_held = !outcome.troubles.is_empty();
    let lacking = &copies.lacking;

    if let Some(blob) = blob {
        // A destination holds the blob: copy it to the ones that lack it. The
        // content key is unchanged, so every copy stays byte-identical and the
        // catalog key keeps decrypting all of them. A destination that does not
        // take it does not keep the others from getting theirs.
        for idx in lacking {
            let dest = store_at(stores, *idx)?;
            if store_copy(outcome, repair, dest, id, &blob).await? {
                outcome.repaired_by_copy += 1;
            }
        }
    } else if may_be_held {
        // Not sealed again: that would part the copy that may be good from its
        // key. The trouble is reported, and the next repair tries again.
        unresolved(outcome, unseen);
    } else if holders
        .iter()
        .any(|holder| !stores.iter().any(|dest| dest.id == *holder))
    {
        // A copy on record at a destination that is not looked at here (there
        // is no backend for it) is not known to be gone either.
        outcome.troubles.push(format!(
            "cannot repair {id}: its only recorded copies are at destinations that cannot be read"
        ));
        unresolved(outcome, unseen);
    } else {
        // No destination holds it, and none has a copy that may still be good:
        // seal it again from its source file, for all of them. The new key is
        // proposed first; the catalog keeps the one on record until a blob
        // sealed under the new one is stored, and the first copy makes it the
        // content's.
        let Some(sealed) = seal_from_source(repair, id, sources).await? else {
            // Not known to be gone from every destination while one could
            // not be looked at: it may have it. The next repair tries again.
            if unseen.is_empty() {
                outcome.unrecoverable = Some(id.to_string());
            }
            unresolved(outcome, unseen);
            return Ok(());
        };
        let key = FreshKey {
            wrapped: sealed.key.wrapped.clone(),
            eph: sealed.key.ephemeral_public_key,
            digest: sealed.blob.digest(),
        };
        if let Err(reason) = propose(repair.recorder, id, key).await? {
            for idx in lacking {
                let dest = store_at(stores, *idx)?;
                outcome.trouble(
                    dest,
                    format!("cannot repair {id} at {}: {reason}", dest.name),
                );
            }
            return Ok(());
        }
        let mut has_copy = false;
        for idx in lacking {
            let dest = store_at(stores, *idx)?;
            has_copy |= store_copy(outcome, repair, dest, id, &sealed.blob).await?;
        }
        outcome.repaired_by_reseal = usize::from(has_copy);
    }

    Ok(())
}

/// Nothing gave the content, and these destinations could not be looked at:
/// they are troubles of the repair, and get no seal from it.
fn unresolved(outcome: &mut ContentOutcome, unseen: Vec<(&Dest, String)>) {
    for (dest, trouble) in unseen {
        outcome.trouble(dest, trouble);
    }
}

/// What the destinations (by index) have of one blob.
struct Copies {
    /// The ones that hold it: recorded, and in place as far as it was looked
    /// at.
    holding: Vec<usize>,
    /// The ones that lack it: not recorded, or recorded and found gone or
    /// damaged.
    lacking: Vec<usize>,
    /// The ones among them that have no record of it: what is there, if
    /// anything, was not looked at.
    unrecorded: Vec<usize>,
}

/// A copy to work from: the blob of the first holder that gives it as it is on
/// record. One that cannot be read while it may be the blob keeps its record
/// (it may be readable another time), but it is neither a source nor verified.
/// One that gives something else is damaged, and one that is not there any
/// more is gone: it stops counting, and gets the blob again like the others
/// that lack it.
///
/// Nothing is read when no destination lacks the blob. The copy is read here,
/// into the scratch directory when it is long, also when a deep look has read
/// it already: a look keeps nothing of what it reads. The holders are marked
/// for the caller to record as verified.
async fn working_copy(
    outcome: &mut ContentOutcome,
    look: Look<'_>,
    scratch: &Scratch,
    stores: &[Dest],
    copies: &mut Copies,
) -> Result<Option<Spooled>> {
    let id = look.id;
    let mut blob = None;
    for idx in std::mem::take(&mut copies.holding) {
        let dest = store_at(stores, idx)?;
        if blob.is_none() && !copies.lacking.is_empty() {
            match read_blob(&dest.store, id, look.digest()?, scratch).await? {
                BlobCopy::Blob(read) => blob = Some(read),
                // Not the blob, or not there any more: found now, by
                // reading it, and dealt with like what a look finds.
                copy @ (BlobCopy::Damaged | BlobCopy::Gone) => {
                    look.lose(dest)?;
                    outcome.damaged += usize::from(matches!(copy, BlobCopy::Damaged));
                    outcome.missing += 1;
                    copies.lacking.push(idx);
                    continue;
                }
                BlobCopy::Unread(err) => {
                    outcome.trouble(dest, format!("cannot read {id} at {}: {err:#}", dest.name));
                    continue;
                }
            }
        }
        outcome
            .verified
            .push((look.content, dest.id, CopyState::Verified));
    }

    Ok(blob)
}

/// Without a recorded copy to work from: a destination may have the blob
/// without a record of it (a run or a repair was stopped between writing it
/// and recording it, or the destination was removed and added again). When its
/// bytes are those on record, the recorded key opens it, and it is the copy to
/// work from.
///
/// Its destination still lacks the blob and gets it like the others: written
/// again from these bytes and then recorded. A copy counts only once `put` has
/// returned for it, which is what says that the file and its name are on disk,
/// and nothing says so of a file that was found. Writing it again also makes a
/// file of its own of a blob that was a link to something else.
///
/// Something of the recorded size that cannot be read may be the blob too:
/// that is a trouble, so the content is not sealed again while it is there. A
/// destination that could not be looked at is put in `unseen` with the reason:
/// it does not hold a re-seal back (nothing says that anything is there), but
/// the content is not known to be gone while it is not seen.
async fn unrecorded_blob<'a>(
    outcome: &mut ContentOutcome,
    look: Look<'_>,
    scratch: &Scratch,
    stores: &'a [Dest],
    copies: &Copies,
    unseen: &mut Vec<(&'a Dest, String)>,
) -> Result<Option<Spooled>> {
    let Some(digest) = look.digest else {
        return Ok(None);
    };
    let mut unread = Vec::new();
    for idx in &copies.unrecorded {
        let dest = store_at(stores, *idx)?;
        match unrecorded_copy(dest, look.id, digest, scratch).await? {
            Unrecorded::Blob(blob) => {
                outcome.from_unrecorded += 1;
                return Ok(Some(blob));
            }
            Unrecorded::Unread(trouble) => unread.push((dest, trouble)),
            Unrecorded::Unseen(trouble) => unseen.push((dest, trouble)),
            Unrecorded::Nothing => {}
        }
    }
    for (dest, trouble) in unread {
        outcome.trouble(dest, trouble);
    }

    Ok(None)
}

/// Look at the copies on record of content that no version has. Nothing is
/// owed of it: a destination that lacks the blob does not miss it, and nothing
/// is copied or sealed. But a run that finds the content again stores nothing
/// where a copy is on record, so a copy that is gone or damaged has to stop
/// counting: a repair records it as lost, like any other.
async fn check_unused(
    outcome: &mut ContentOutcome,
    look: Look<'_>,
    holders: &[i64],
    stores: &[Dest],
) -> Result<()> {
    for dest in stores.iter().filter(|dest| holders.contains(&dest.id)) {
        match look.at(dest).await? {
            Found::InPlace => {
                outcome
                    .verified
                    .push((look.content, dest.id, CopyState::Verified));
            }
            Found::Gone => outcome.unused_missing += 1,
            Found::Damaged => {
                outcome.unused_missing += 1;
                outcome.damaged += 1;
            }
            Found::Unknown(trouble) => outcome.trouble(dest, trouble),
        }
    }

    Ok(())
}

/// What a destination has of a blob that it is recorded to hold.
enum Found {
    /// The blob, as far as it was looked at.
    InPlace,
    Gone,
    /// Something is there that is not the blob on record.
    Damaged,
    /// The destination could not be looked at: why, in words.
    Unknown(String),
}

/// What is at `store` (the destination `name`) of the copy of the blob of
/// `id`, whose digest on record is `digest`, looked at to `depth`. A copy is
/// `Gone` only when the store confirms there is no object, and `Damaged` only
/// on a read: a look of another size is read before it is believed, as what a
/// look gives is the store's word for the object, and a read of another
/// length counts only on the evidence of its body. Nothing of it is kept.
async fn copy_at<S: BlobStore>(
    store: &S,
    name: &str,
    id: &BlobId,
    digest: BlobDigest,
    depth: Depth,
) -> Result<Found> {
    let key = ObjectKey::Blob(id.clone(), digest);
    match store.head(&key).await {
        Ok(Some(meta)) if meta.size == digest.len && depth == Depth::Size => {
            return Ok(Found::InPlace);
        }
        Ok(Some(_)) => {}
        Ok(None) => return Ok(Found::Gone),
        Err(err) => {
            return Ok(Found::Unknown(format!(
                "cannot look for {id} at {name}: {err:#}"
            )));
        }
    }
    Ok(match check_blob(store, id, digest).await? {
        BlobCopy::Blob(()) => Found::InPlace,
        BlobCopy::Damaged => Found::Damaged,
        BlobCopy::Gone => Found::Gone,
        BlobCopy::Unread(err) => Found::Unknown(format!("cannot read {id} at {name}: {err:#}")),
    })
}

/// How the recorded copies of one blob are looked at.
#[derive(Clone, Copy)]
struct Look<'a> {
    repair: Option<Repair<'a>>,
    /// The content whose blob it is, and the blob's name.
    content: ContentId,
    id: &'a BlobId,
    digest: Option<BlobDigest>,
    depth: Depth,
}

impl Look<'_> {
    /// What each destination has of the blob: it holds it (recorded, and in
    /// place), it lacks it (not recorded; or recorded and found gone or
    /// damaged), or the copy it is recorded to hold could not be looked at,
    /// which is noted in `outcome`.
    async fn at_all(
        &self,
        outcome: &mut ContentOutcome,
        holders: &[i64],
        stores: &[Dest],
    ) -> Result<Copies> {
        let mut copies = Copies {
            holding: Vec::new(),
            lacking: Vec::new(),
            unrecorded: Vec::new(),
        };
        for (idx, dest) in stores.iter().enumerate() {
            if !holders.contains(&dest.id) {
                copies.lacking.push(idx);
                copies.unrecorded.push(idx);
                continue;
            }
            match self.at(dest).await? {
                Found::InPlace => copies.holding.push(idx),
                Found::Gone => copies.lacking.push(idx),
                Found::Damaged => {
                    outcome.damaged += 1;
                    copies.lacking.push(idx);
                }
                Found::Unknown(trouble) => outcome.trouble(dest, trouble),
            }
        }

        Ok(copies)
    }

    /// Look for a recorded copy. With a repair, one that is gone or damaged
    /// stops counting at once: before the next destination is looked at, and
    /// before anything is tried about it.
    async fn at(&self, dest: &Dest) -> Result<Found> {
        let found = copy_at(&dest.store, &dest.name, self.id, self.digest()?, self.depth).await?;
        if matches!(found, Found::Gone | Found::Damaged) {
            self.lose(dest)?;
        }
        Ok(found)
    }

    /// The digest that a copy on record is a copy of.
    fn digest(&self) -> Result<BlobDigest> {
        self.digest.ok_or_else(|| {
            anyhow!(
                "the catalog records a copy of {} and no blob to check it against",
                self.id
            )
        })
    }

    /// With a repair, record that the destination does not hold the blob.
    fn lose(&self, dest: &Dest) -> Result<()> {
        if let Some(repair) = self.repair {
            repair
                .catalog
                .record_copy_states(&[(self.content, dest.id, CopyState::Lost)])?;
        }

        Ok(())
    }
}

/// What a destination that has no record of holding a blob has where the
/// blob would be.
enum Unrecorded {
    /// The blob on record.
    Blob(Spooled),
    /// Something of the size of the blob that could not be read.
    Unread(String),
    /// The destination could not be looked at: nothing says that anything is
    /// there, and nothing that nothing is.
    Unseen(String),
    /// Nothing that counts: no object, or one of another size or with other
    /// bytes.
    Nothing,
}

/// Look at a destination that has no record of holding a blob. Only what is
/// the blob on record is a copy; anything else there is written over like any
/// place that lacks the blob.
async fn unrecorded_copy(
    dest: &Dest,
    id: &BlobId,
    digest: BlobDigest,
    scratch: &Scratch,
) -> Result<Unrecorded> {
    let key = ObjectKey::Blob(id.clone(), digest);
    match dest.store.head(&key).await {
        Ok(Some(meta)) if meta.size == digest.len => {}
        Ok(_) => return Ok(Unrecorded::Nothing),
        Err(err) => {
            return Ok(Unrecorded::Unseen(format!(
                "cannot look for {id} at {}, which no recorded copy gives: {err:#}",
                dest.name
            )));
        }
    }

    Ok(match read_blob(&dest.store, id, digest, scratch).await? {
        BlobCopy::Blob(blob) => Unrecorded::Blob(blob),
        BlobCopy::Damaged | BlobCopy::Gone => Unrecorded::Nothing,
        BlobCopy::Unread(err) => Unrecorded::Unread(format!(
            "cannot read what is at {} in place of {id}, which no recorded copy gives: {err:#}",
            dest.name
        )),
    })
}

/// Put a blob at one destination and record the copy, before anything else is
/// waited for: a repair that is stopped after this has the copy on record
/// (see [`write_blob`]). `false` means that the destination did not take the
/// blob, which is noted in `outcome`: it could not be written, or another
/// object is at its name there, which is never written over.
async fn store_copy(
    outcome: &mut ContentOutcome,
    repair: Repair<'_>,
    dest: &Dest,
    id: &ContentId,
    blob: &Spooled,
) -> Result<bool> {
    let trouble = match write_blob(repair.recorder, &dest.store, dest.id, id, blob).await? {
        Wrote::Copy => return Ok(true),
        Wrote::Refused(reason) => format!("cannot repair {id} at {}: {reason}", dest.name),
        Wrote::Foreign => format!(
            "cannot repair {id} at {}: another object is at its name, and is left as it is (it \
             is not the blob on record: damaged, or not one this backup stored). Move it away \
             for a repair to store {id} there",
            dest.name
        ),
        Wrote::Failed(err) => format!("cannot store {id} at {}: {err:#}", dest.name),
    };
    outcome.trouble(dest, trouble);
    Ok(false)
}

fn store_at(stores: &[Dest], idx: usize) -> Result<&Dest> {
    stores
        .get(idx)
        .ok_or_else(|| anyhow!("store index {idx} out of range"))
}

/// Seal a content id again from one of its source files, under a fresh key,
/// as the file is read. Nothing is recorded: the caller stores the blob and
/// then records the key and the digest together with the copies it made.
///
/// Returns `Ok(None)` when there is no source path, or none of the candidate
/// paths still reads back with matching content — i.e. the blob is genuinely
/// unrecoverable.
async fn seal_from_source(
    repair: Repair<'_>,
    id: &ContentId,
    sources: &[PathBuf],
) -> Result<Option<Sealed>> {
    let sealing = Sealing {
        public_key: repair.public_key,
        naming_key: repair.naming_key.clone(),
        scratch: repair.scratch.clone(),
    };

    // Find a source file that still exists and whose content matches the id. A
    // path that is now a symlink, or leads through one, is not read: the scan does
    // not follow links.
    for path in sources {
        if !is_plain_source_file(path).await {
            continue;
        }
        let (sealing, source, id) = (sealing.clone(), path.clone(), *id);
        let seal = move || sealing.seal_file(&source, &id);
        if let Source::Sealed(sealed) = tokio::task::spawn_blocking(seal).await?? {
            return Ok(Some(sealed));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite::{SealedKey, WriteIntent};
    use crate::{
        engine::{
            create::{CreateBackupRequest, created as create},
            run::{IgnoreRules, RunBackupRequest, run},
            testing::{Blobs, Stepper, TempRoot, make_namespace, stepping_runtime},
            wkey,
        },
        utils::{
            crypto::{content_key_aad, decrypt, open_content, seal_content},
            hash::blake3_keyed_bytes,
        },
    };
    use anyhow::anyhow;
    use bip39::{Language, Mnemonic};
    use std::fs;

    /// A look of another size is not the store's last word: the copy is
    /// read before it stops counting, and counts when it is the blob. Only
    /// a read borne out by the body, or a confirmed absence, takes it off.
    #[tokio::test]
    async fn a_look_of_another_size_is_read_before_a_copy_stops_counting() -> Result<()> {
        use crate::storage::{s3::mock::Answer, spool::Spooled};
        let (mock, store) = crate::storage::s3::mocked().await?;
        let blob: Vec<u8> = (0..=250_u8).cycle().take(3000).collect();
        let id = BlobId::new("abcd1234")?;
        let digest = BlobDigest::of(&blob);
        store
            .create_spooled(
                &ObjectKey::Blob(id.clone(), digest),
                &Spooled::of(blob.clone()),
            )
            .await?;
        mock.hook(|request, state| {
            (request.method == "HEAD").then(|| {
                let mut reply = state.answer(request);
                for (name, value) in &mut reply.headers {
                    if name.eq_ignore_ascii_case("content-length") {
                        *value = "2".to_string();
                    }
                }
                Answer::from(reply)
            })
        });
        for depth in [Depth::Size, Depth::Bytes] {
            let found = copy_at(&store, "d", &id, digest, depth).await?;
            assert!(matches!(found, Found::InPlace), "{depth:?}");
        }

        // So is a catalog or a head the destination has the credit of.
        let key = ObjectKey::Blob(id.clone(), digest);
        let found = look_at(&store, &key, digest, Depth::Size).await?;
        assert!(matches!(found, BlobCopy::Blob(())));

        // What a read bears out is damage; a confirmed absence is gone.
        mock.hook(|_, _| None);
        let name = mock
            .state()
            .objects
            .keys()
            .next()
            .cloned()
            .ok_or_else(|| anyhow!("no object"))?;
        mock.state()
            .objects
            .insert(name, blob.get(..2900).unwrap_or_default().to_vec());
        let found = copy_at(&store, "d", &id, digest, Depth::Size).await?;
        assert!(matches!(found, Found::Damaged));
        mock.state().objects.clear();
        let found = copy_at(&store, "d", &id, digest, Depth::Size).await?;
        assert!(matches!(found, Found::Gone));
        Ok(())
    }

    struct Fixture {
        _tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        mnemonic: Mnemonic,
        naming_key: NamingKey,
        keys: Keys,
    }

    /// Build a backup, write `files` into the source dir, and run it so every
    /// filesystem destination holds the blobs.
    ///
    /// `dest_count` filesystem destinations are created (`dest0`, `dest1`, …).
    /// When `with_s3` is set, an extra `s3://…` destination is also *configured*
    /// (to exercise the "skip unsupported backend" path) but is not returned in
    /// `Fixture::dests`, since there is no local store to inspect for it.
    async fn build(files: &[(&str, &[u8])], dest_count: usize, with_s3: bool) -> Result<Fixture> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        for (name, contents) in files {
            let path = src.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, contents)?;
        }

        let dests: Vec<PathBuf> = (0..dest_count)
            .map(|i| tmp.path().join(format!("dest{i}")))
            .collect();

        let mut configured: Vec<String> = dests
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();

        let created = create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: configured.clone(),
        })?;
        if with_s3 {
            // An S3 destination that was never enrolled, at a host that
            // s3m's config does not have.
            configured.push("s3://example-bucket/prefix".to_string());
            SqliteCatalog::open(&cfg.join("t.db"))?
                .set_destinations(&configured, &crate::db::sqlite::Idents::new())?;
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let keys = wkey::cached_keys(&cfg, "t")?;
        let naming_key = keys.naming_key.clone();

        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;

        Ok(Fixture {
            _tmp: tmp,
            cfg,
            src,
            dests,
            mnemonic,
            naming_key,
            keys,
        })
    }

    /// Convenience: one "hello world" file across `dest_count` filesystem
    /// destinations.
    async fn setup(dest_count: usize) -> Result<Fixture> {
        build(&[("a.txt", b"hello world")], dest_count, false).await
    }

    impl Fixture {
        /// The backup's lock, as a repair is given it.
        fn lock(&self) -> Result<CatalogLock> {
            CatalogLock::try_acquire(&self.cfg, "t")
        }

        fn store(&self, i: usize) -> Result<Blobs> {
            self.dests
                .get(i)
                .map(Blobs::new)
                .ok_or_else(|| anyhow!("no destination {i}"))
        }
    }

    /// Decrypt the stored blob for `id` from `store` using the catalog's current
    /// wrapped key and the recovery mnemonic.
    async fn decrypt_blob(
        catalog: &SqliteCatalog,
        store: &Blobs,
        mnemonic: &Mnemonic,
        id: &ContentId,
    ) -> Result<Vec<u8>> {
        let (wrapped, eph) = catalog
            .wrapped_content_key(id)?
            .ok_or_else(|| anyhow!("no wrapped key"))?;
        let key_vec = decrypt(&wrapped, &eph, mnemonic, &content_key_aad(&id.to_hex()))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let blob = store.get(id).await?;
        Ok(open_content(&blob, &id.to_hex(), &key)?.to_vec())
    }

    impl Fixture {
        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// What the catalog records for each copy of `id`, by destination in the
        /// order they were added: its state, and whether it has an upload and a
        /// verification time.
        fn copies(&self, id: &ContentId) -> Result<Vec<(String, bool, bool)>> {
            let conn = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            let copies = conn
                .prepare(
                    "SELECT BlobCopies.state,
                            BlobCopies.uploaded_at IS NOT NULL,
                            BlobCopies.verified_at IS NOT NULL
                     FROM BlobCopies
                     JOIN Files ON Files.file_id = BlobCopies.file_id
                     WHERE Files.hash = ?1
                     ORDER BY BlobCopies.dest_id",
                )?
                .query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(copies)
        }

        /// For each destination, whether it holds every blob of the latest
        /// version.
        fn held(&self) -> Result<Vec<bool>> {
            let catalog = self.catalog()?;
            let version = catalog
                .latest_version()?
                .ok_or_else(|| anyhow!("no version"))?;
            Ok(catalog
                .version_seals(version)?
                .into_iter()
                .map(|seal| seal.held_at.is_some())
                .collect())
        }
    }

    fn state(state: &str, uploaded: bool, verified: bool) -> (String, bool, bool) {
        (state.to_string(), uploaded, verified)
    }

    /// Change one bit of a stored blob where it lies: the size stays.
    async fn flip_a_bit(store: &Blobs, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id).await?;
        let last = bytes.last_mut().ok_or_else(|| anyhow!("an empty blob"))?;
        *last ^= 1;
        store.put(id, &bytes).await
    }

    /// Cut the last byte off a stored blob.
    async fn cut_short(store: &Blobs, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id).await?;
        bytes.pop();
        store.put(id, &bytes).await
    }

    /// Whether the troubles of a repair are exactly one object at each of
    /// `count` destinations that is left as it is (never written over).
    fn left_as_it_is(report: &VerifyReport, count: usize) -> bool {
        report.troubles.len() == count
            && report
                .troubles
                .iter()
                .all(|trouble| trouble.contains("left as it is"))
    }

    /// A check as `verify --deep` runs it: every copy is read. It is given no
    /// lock and no naming key, so it needs no secret.
    async fn deep_check(fx: &Fixture) -> Result<VerifyReport> {
        verify_to(&fx.cfg, "t", None, None, Depth::Bytes, None).await
    }

    /// A copy that was cut short is not the blob: the size that the destination
    /// gives is enough to tell, so a check that reads nothing finds it. A
    /// repair stops counting it and does not write over it (what is there is
    /// not the blob on record, and is left as it is); once it is moved away, a
    /// repair writes the blob again from a copy that is whole.
    #[tokio::test]
    async fn a_copy_cut_short_is_found_by_its_size() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let whole = fx.store(1)?.get(&id).await?;
        cut_short(&fx.store(0)?, &id).await?;
        let uploaded = state("uploaded", true, false);

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.missing, report.damaged), (1, 1));
        // A check records nothing.
        assert_eq!(fx.copies(&id)?, vec![uploaded.clone(), uploaded]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.damaged), (1, 1));
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_ne!(fx.store(0)?.get(&id).await?, whole);
        assert_eq!(fx.held()?, vec![false, true]);

        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(fx.store(0)?.get(&id).await?, whole);
        assert_eq!(fx.held()?, vec![true, true]);

        let report = deep_check(&fx).await?;
        assert_eq!((report.missing, report.damaged), (0, 0));

        Ok(())
    }

    /// A copy whose bytes changed and whose size did not is found by reading
    /// it: by `--deep`, which needs no mnemonic, and not by a check that only
    /// looks. A deep repair stops counting it and leaves it as it is; once it
    /// is moved away, a repair writes the blob again.
    #[tokio::test]
    async fn a_copy_with_other_bytes_is_found_by_reading_it() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let whole = fx.store(1)?.get(&id).await?;
        flip_a_bit(&fx.store(0)?, &id).await?;
        let uploaded = state("uploaded", true, false);

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.missing, report.damaged), (0, 0));

        let report = deep_check(&fx).await?;
        assert_eq!((report.missing, report.damaged), (1, 1));
        assert_eq!(fx.copies(&id)?, vec![uploaded.clone(), uploaded]);
        assert_ne!(fx.store(0)?.get(&id).await?, whole);

        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!((report.missing, report.damaged), (1, 1));
        assert_eq!(report.repaired_by_copy, 0);
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_ne!(fx.store(0)?.get(&id).await?, whole);

        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(fx.store(0)?.get(&id).await?, whole);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(0)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );
        assert_eq!(deep_check(&fx).await?.missing, 0);

        Ok(())
    }

    /// The copy a repair works from is read and compared, also without
    /// `--deep`: a damaged copy is not written to the destination that lacks
    /// the blob. It stops counting, and the content is sealed again from its
    /// source, for the destinations that have nothing at its name (the
    /// damaged one is left as it is); without a source nothing is written at
    /// all.
    #[tokio::test]
    async fn a_damaged_copy_is_not_passed_on() -> Result<()> {
        // With the source at hand: both destinations get a fresh blob.
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let old_key = fx.catalog()?.wrapped_content_key(&id)?;
        flip_a_bit(&fx.store(0)?, &id).await?;
        fx.store(1)?.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.damaged), (2, 1));
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 1));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_ne!(fx.catalog()?.wrapped_content_key(&id)?, old_key);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );
        // Moved away, the damaged copy makes room for the blob on record.
        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(0)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );
        assert_eq!(deep_check(&fx).await?.missing, 0);

        // Without it: the damaged copy stays where it is and goes nowhere,
        // whether a look tells that it is damaged or only reading it does.
        for cut in [true, false] {
            let fx = setup(2).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            if cut {
                cut_short(&fx.store(0)?, &id).await?;
            } else {
                flip_a_bit(&fx.store(0)?, &id).await?;
            }
            fx.store(1)?.remove(&id).await?;
            fs::remove_file(fx.src.join("a.txt"))?;

            let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            assert_eq!(report.unrecoverable, vec![id.to_hex()]);
            assert_eq!((report.missing, report.damaged), (2, 1));
            assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
            assert!(!fx.store(1)?.exists(&id).await?);
            let pending = state("pending", false, false);
            assert_eq!(fx.copies(&id)?, vec![pending.clone(), pending]);
            assert_eq!(fx.held()?, vec![false, false]);
        }

        Ok(())
    }

    /// The second destination of a backup has a good copy that is not on
    /// record, the copy on record at the first is damaged (other bytes of the
    /// same size), and there is no source to seal from.
    async fn only_an_unrecorded_copy_is_good() -> Result<(Fixture, ContentId, Vec<u8>)> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let second = catalog
            .destinations()?
            .get(1)
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no second destination"))?;
        let good = fx.store(1)?.get(&id).await?;
        catalog.record_copy_states(&[(id, second, CopyState::Lost)])?;
        flip_a_bit(&fx.store(0)?, &id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;

        Ok((fx, id, good))
    }

    /// A destination has a good copy that is not on record (a run or a repair
    /// was stopped between writing it and recording it), and the copy that is
    /// on record is damaged. The good copy is the only one left: a repair does
    /// not write the damaged bytes over it. It works from the good copy, since
    /// its bytes are those on record: it is put on disk again where it is,
    /// which is what puts it on record. The damaged one is not written over
    /// (nothing says what it is); once it is moved away, a repair writes the
    /// blob there from the good one.
    #[tokio::test]
    async fn a_good_copy_without_a_record_is_the_one_to_work_from() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_eq!((report.missing, report.damaged), (2, 1));
        assert_eq!(report.from_unrecorded, 1);
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert_eq!(fx.store(1)?.get(&id).await?, good);
        assert_ne!(fx.store(0)?.get(&id).await?, good);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        let uploaded = state("uploaded", true, false);
        assert_eq!(
            fx.copies(&id)?,
            vec![state("pending", false, false), uploaded.clone()]
        );
        assert_eq!(fx.held()?, vec![false, true]);

        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert_eq!(fx.store(0)?.get(&id).await?, good);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        // The copy worked from was read whole: it is verified.
        assert_eq!(
            fx.copies(&id)?,
            vec![uploaded, state("verified", true, true)]
        );
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(deep_check(&fx).await?.missing, 0);

        Ok(())
    }

    /// A blob that is a link, here to a good copy elsewhere, is not a copy: it
    /// may lead to another disk. A repair does not work from it, and leaves
    /// what it leads to as it is.
    #[tokio::test]
    async fn a_blob_that_is_a_link_is_not_worked_from() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        let unrecorded = blob_path(&fx, 1, &id)?;
        let elsewhere = fx.cfg.join("elsewhere");
        fs::rename(&unrecorded, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &unrecorded)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.unrecoverable, vec![id.to_hex()]);
        assert_eq!(report.from_unrecorded, 0);
        assert_eq!(fs::read(&elsewhere)?, good);

        Ok(())
    }

    /// A copy without a record counts once it is put on disk again where it
    /// is, not when it is found: its bytes are those on record, and the file
    /// and its directory are synced before it counts. That writes nothing, so
    /// a directory that cannot be written is no hindrance. The destination
    /// that lacks the blob is repaired from it, under the key on record.
    #[tokio::test]
    async fn a_copy_without_a_record_counts_once_it_is_put_on_disk_again() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        fx.store(0)?.remove(&id).await?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;
        let unrecorded = blob_path(&fx, 1, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a blob without a directory"))?;
        if !deny_writes(shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (1, 2));
        assert_eq!(fx.store(0)?.get(&id).await?, good);
        assert_eq!(fx.store(1)?.get(&id).await?, good);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        let uploaded = state("uploaded", true, false);
        assert_eq!(fx.copies(&id)?, vec![uploaded.clone(), uploaded]);
        assert_eq!(fx.held()?, vec![true, true]);

        Ok(())
    }

    /// Something of the size of the blob that is there without a record and
    /// cannot be read may be the blob, and the only good copy of it. The
    /// content is not sealed again while it is there, source or no source:
    /// that would part it from its key. Once it can be read it is the copy to
    /// work from.
    #[tokio::test]
    async fn something_unreadable_without_a_record_keeps_the_key() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        fs::write(fx.src.join("a.txt"), b"hello world")?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;
        let unrecorded = blob_path(&fx, 1, &id)?;
        if !deny_access(&unrecorded)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&unrecorded)?;
        let report = repaired?;
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot read what is at")),
            "{:?}",
            report.troubles
        );
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(fx.store(1)?.get(&id).await?, good);
        let pending = state("pending", false, false);
        assert_eq!(fx.copies(&id)?, vec![pending.clone(), pending]);

        // Readable: it is the copy, and the damaged one is left as it is.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (1, 1));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(fx.held()?, vec![false, true]);

        Ok(())
    }

    /// A destination without a record that cannot be looked at may have the
    /// blob: with no other copy and no source, the content is not said to be
    /// gone from every destination. The trouble names the destination, and the
    /// repair that can look there recovers the content. With a source at hand
    /// such a destination holds nothing back: the content is sealed again for
    /// the destinations that can be written.
    #[tokio::test]
    async fn a_destination_that_cannot_be_looked_at_is_not_said_to_be_empty() -> Result<()> {
        let (fx, id, _) = only_an_unrecorded_copy_is_good().await?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;
        let unrecorded = blob_path(&fx, 1, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a blob without a directory"))?;
        if !deny_access(shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot look for")),
            "{:?}",
            report.troubles
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (1, 1));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_eq!(fx.held()?, vec![false, true]);

        // With the source, and nothing at the first: sealed again where it can
        // be written.
        let (fx, id, _) = only_an_unrecorded_copy_is_good().await?;
        fs::write(fx.src.join("a.txt"), b"hello world")?;
        fx.store(0)?.remove(&id).await?;
        let unrecorded = blob_path(&fx, 1, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a blob without a directory"))?;
        deny_access(shard)?;
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert_eq!(report.repaired_by_reseal, 1);
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot store")),
            "{:?}",
            report.troubles
        );
        assert_ne!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(fx.held()?, vec![true, false]);

        Ok(())
    }

    /// Every destination that keeps a repair from knowing is named, not only
    /// the first: here a recorded copy that cannot be read, and a destination
    /// without a record that cannot be looked at.
    #[tokio::test]
    async fn each_destination_that_cannot_be_seen_is_reported() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let third = catalog
            .destinations()?
            .get(2)
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no third destination"))?;
        catalog.record_copy_states(&[(id, third, CopyState::Lost)])?;
        fx.store(1)?.remove(&id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let recorded = blob_path(&fx, 0, &id)?;
        let unrecorded = blob_path(&fx, 2, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a blob without a directory"))?;
        if !deny_access(&recorded)? || !deny_access(shard)? {
            allow_writes(&recorded)?;
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&recorded)?;
        allow_writes(shard)?;
        let troubles = repaired?.troubles;
        assert!(
            matches!(
                troubles.as_slice(),
                [look, read] if look.contains("cannot look for") && read.contains("cannot read")
            ),
            "{troubles:?}"
        );
        assert_eq!(fx.held()?, vec![true, false, false]);

        Ok(())
    }

    /// What is at a destination without a record is worked from only when it
    /// is the blob on record. Anything else there is left as it is, and once
    /// it is moved away the blob is written there from a good copy, or, when
    /// there is none, as the content sealed again.
    #[tokio::test]
    async fn something_else_without_a_record_is_not_worked_from() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let second = catalog
            .destinations()?
            .get(1)
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no second destination"))?;
        let good = fx.store(0)?.get(&id).await?;
        let lose_second = || catalog.record_copy_states(&[(id, second, CopyState::Lost)]);

        // The same size and other bytes, with a good copy on record elsewhere.
        lose_second()?;
        flip_a_bit(&fx.store(1)?, &id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (0, 0));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_ne!(fx.store(1)?.get(&id).await?, good);
        fx.store(1)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (0, 1));
        assert_eq!(fx.store(1)?.get(&id).await?, good);

        // And with no good copy anywhere: sealed again, under a new key, where
        // nothing is at its name.
        let key = catalog.wrapped_content_key(&id)?;
        lose_second()?;
        flip_a_bit(&fx.store(1)?, &id).await?;
        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_reseal), (0, 1));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_ne!(catalog.wrapped_content_key(&id)?, key);
        fx.store(1)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(deep_check(&fx).await?.missing, 0);

        Ok(())
    }

    /// A run of the backup in `fx`, as the next command after one that was
    /// stopped.
    async fn run_again(fx: &Fixture) -> Result<crate::engine::run::RunBackupResult> {
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await
    }

    #[tokio::test]
    async fn blob_versions_restore_after_refusing_a_pack_write() -> Result<()> {
        use crate::engine::{pack::PackBuilder, restore};

        let fx = setup(1).await?;
        let catalog = fx.catalog()?;
        let destinations = catalog.destinations()?;
        let [dest] = destinations.as_slice() else {
            return Err(anyhow!("expected one destination"));
        };
        let scratch = Scratch::new(&fx.cfg);
        let mut builder = PackBuilder::new(&scratch)?;
        builder.push(b"a chunk from a pack write", &fx.naming_key)?;
        let (_, proposal) = builder.finish(&catalog.public_key()?)?;
        assert!(catalog.propose_pack(&proposal, &[dest.id]).is_err());
        assert_eq!(catalog.pack_intents(&[dest.id])?, []);
        assert_eq!(run_again(&fx).await?.stored_blobs, 0);
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        let original = fx.src.join("a.txt");
        fs::write(&original, b"changed bytes")?;
        let changed = run_again(&fx).await?;
        assert_eq!(changed.stored_blobs, 1);
        for (version, contents) in [
            (1, b"hello world".as_slice()),
            (changed.version, b"changed bytes".as_slice()),
        ] {
            let selection = restore::select(&fx.cfg, "t", None, Some(version))?
                .ok_or_else(|| anyhow!("missing version {version}"))?;
            let into = tempfile::tempdir()?;
            let report = restore::restore(
                selection,
                &fx.mnemonic,
                &restore::RestoreOptions {
                    into: into.path().to_path_buf(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert_eq!(report.restored, 1);
            assert_eq!(
                fs::read(into.path().join(original.strip_prefix("/")?))?,
                contents
            );
        }
        Ok(())
    }

    /// A content sealed again by a command that was stopped: "hello world"
    /// was lost at both destinations and its source is gone, a new blob of it
    /// was sealed and proposed, its write was intended at the destinations in
    /// `intended`, the blob was put at those in `put`, and nothing was
    /// recorded after that. Gives the fixture, the content id, the ids of the
    /// destinations, the new blob and its key.
    async fn stopped_reseal(
        intended: &[usize],
        put: &[usize],
    ) -> Result<(Fixture, ContentId, Vec<i64>, Vec<u8>, (Vec<u8>, [u8; 32]))> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let dests: Vec<i64> = catalog
            .destinations()?
            .iter()
            .map(|destination| destination.id)
            .collect();
        for (index, dest_id) in dests.iter().enumerate() {
            fx.store(index)?.remove(&id).await?;
            catalog.record_copy_states(&[(id, *dest_id, CopyState::Lost)])?;
        }
        fs::remove_file(fx.src.join("a.txt"))?;

        let sealed = seal_content(b"hello world", &catalog.public_key()?, &id.to_hex())?;
        let digest = BlobDigest::of(&sealed.blob);
        catalog.propose(
            &id,
            &SealedKey {
                wrapped: &sealed.wrapped_key,
                eph: &sealed.ephemeral_public_key,
                digest,
            },
        )?;
        for index in intended {
            let dest_id = dests.get(*index).ok_or_else(|| anyhow!("no {index}"))?;
            catalog.intend_write(&id, *dest_id, digest)?;
        }
        for index in put {
            fx.store(*index)?.put(&id, &sealed.blob).await?;
        }
        let key = (sealed.wrapped_key, sealed.ephemeral_public_key);
        Ok((fx, id, dests, sealed.blob, key))
    }

    /// A command was stopped after it put the blob at both destinations and
    /// before it recorded either copy, and the source is gone since. The next
    /// repair, or the next run, finds each blob whole where it was intended,
    /// puts it on disk again and counts it: the content is recovered, under
    /// the key it was sealed with.
    #[tokio::test]
    async fn a_write_stopped_after_its_put_is_taken_by_the_next_command() -> Result<()> {
        for by_run in [false, true] {
            let (fx, id, _, blob, key) = stopped_reseal(&[0, 1], &[0, 1]).await?;
            if by_run {
                let result = run_again(&fx).await?;
                assert!(
                    result.destinations.iter().all(|report| matches!(
                        report.outcome,
                        crate::engine::run::DestinationOutcome::Supplied
                    )),
                    "by run: {by_run}"
                );
            } else {
                let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
                assert_eq!(report.troubles, Vec::<String>::new());
                assert_eq!(report.unrecoverable, Vec::<String>::new());
            }
            let catalog = fx.catalog()?;
            assert_eq!(catalog.wrapped_content_key(&id)?, Some(key));
            assert_eq!(catalog.blob_digest(&id)?, Some(BlobDigest::of(&blob)));
            // Read whole by the repair, it is verified as well.
            let counted = if by_run {
                state("uploaded", true, false)
            } else {
                state("verified", true, true)
            };
            assert_eq!(fx.copies(&id)?, vec![counted.clone(), counted]);
            assert_eq!(fx.held()?, vec![true, true]);
            for dest in 0..2 {
                assert_eq!(
                    decrypt_blob(&catalog, &fx.store(dest)?, &fx.mnemonic, &id).await?,
                    b"hello world"
                );
            }
            assert_eq!(deep_check(&fx).await?.missing, 0);
        }

        Ok(())
    }

    /// A command was stopped before it put the blob anywhere. The next repair
    /// finds nothing at its name: the writes are given up, the key on record
    /// is the one it was, and the content can be sealed again once its source
    /// is back (the proposal that nothing was written of gives way).
    #[tokio::test]
    async fn a_write_stopped_before_its_put_is_given_up() -> Result<()> {
        let (fx, id, dests, _, key) = stopped_reseal(&[0, 1], &[]).await?;
        let old_key = fx.catalog()?.wrapped_content_key(&id)?;
        assert_ne!(old_key, Some(key.clone()));

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);
        assert_eq!(fx.catalog()?.write_intents(&dests)?, Vec::new());
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, old_key);

        fs::write(fx.src.join("a.txt"), b"hello world")?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.troubles, Vec::<String>::new());
        let new_key = fx.catalog()?.wrapped_content_key(&id)?;
        assert_ne!(new_key, old_key);
        assert_ne!(new_key, Some(key));
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(deep_check(&fx).await?.missing, 0);

        Ok(())
    }

    /// A command was stopped with its blob put at the second destination,
    /// and the first cannot be looked at now. Whether or not the blob is
    /// there, the write at the first stays on record and keeps the key: the
    /// content is not sealed again under another one, which would part what
    /// may be there from its key. Once the first can be looked at, its blob
    /// counts.
    #[tokio::test]
    async fn a_write_that_cannot_be_told_keeps_its_key() -> Result<()> {
        for put_at_second in [true, false] {
            let put: &[usize] = if put_at_second { &[0, 1] } else { &[0] };
            let (fx, id, dests, _, key) = stopped_reseal(&[0, 1], put).await?;
            fs::write(fx.src.join("a.txt"), b"hello world")?;
            let first = dests.first().copied().ok_or_else(|| anyhow!("no first"))?;
            let shard = blob_path(&fx, 0, &id)?;
            let shard = shard
                .parent()
                .ok_or_else(|| anyhow!("a blob without a directory"))?
                .to_path_buf();
            if !deny_access(&shard)? {
                return Ok(());
            }

            let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
            allow_writes(&shard)?;
            let report = repaired?;
            assert!(
                report
                    .troubles
                    .iter()
                    .any(|trouble| trouble.contains("cannot tell what a write")),
                "second: {put_at_second}, {:?}",
                report.troubles
            );
            assert_eq!(report.repaired_by_reseal, 0, "second: {put_at_second}");
            let catalog = fx.catalog()?;
            let [intent] = <[WriteIntent; 1]>::try_from(catalog.write_intents(&[first])?)
                .map_err(|_| anyhow!("not one write at the first"))?;
            assert!(!intent.conflict);
            if put_at_second {
                assert_eq!(catalog.wrapped_content_key(&id)?, Some(key.clone()));
            }
            // Nothing else is sealed for the content while it is pending.
            let other = seal_content(b"hello world", &catalog.public_key()?, &id.to_hex())?;
            assert!(
                catalog
                    .propose(
                        &id,
                        &SealedKey {
                            wrapped: &other.wrapped_key,
                            eph: &other.ephemeral_public_key,
                            digest: BlobDigest::of(&other.blob),
                        },
                    )
                    .is_err()
            );

            let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            assert_eq!(
                report.troubles,
                Vec::<String>::new(),
                "second: {put_at_second}"
            );
            assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, Some(key));
            assert_eq!(fx.held()?, vec![true, true]);
            assert_eq!(deep_check(&fx).await?.missing, 0);
        }

        Ok(())
    }

    /// Where a write was intended, another object is found: of the size of
    /// the blob, or of another size. It is not the blob, and it is left as it
    /// is, on record as a conflict; the content is sealed for the other
    /// destination, and the first gets it once the object is moved away.
    #[tokio::test]
    async fn another_object_where_a_write_was_intended_is_left_as_it_is() -> Result<()> {
        for same_size in [true, false] {
            let (fx, id, dests, blob, _) = stopped_reseal(&[0], &[]).await?;
            let mut other = blob.clone();
            if same_size {
                if let Some(last) = other.last_mut() {
                    *last ^= 1;
                }
            } else {
                other.push(0);
            }
            fx.store(0)?.put(&id, &other).await?;
            fs::write(fx.src.join("a.txt"), b"hello world")?;

            let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            assert_eq!(
                fx.store(0)?.get(&id).await?,
                other,
                "same size: {same_size}"
            );
            let first = dests.first().copied().ok_or_else(|| anyhow!("no first"))?;
            let [conflict] = <[WriteIntent; 1]>::try_from(fx.catalog()?.write_intents(&[first])?)
                .map_err(|_| anyhow!("not one conflict at the first"))?;
            assert!(conflict.conflict);
            // Found by the reconciliation, and again by the repair of the content.
            assert!(left_as_it_is(&report, 2), "{:?}", report.troubles);
            assert_eq!(report.repaired_by_reseal, 1);
            assert_eq!(fx.held()?, vec![false, true]);

            fx.store(0)?.remove(&id).await?;
            let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            assert_eq!(report.troubles, Vec::<String>::new());
            assert_eq!(report.repaired_by_copy, 1);
            assert_eq!(fx.catalog()?.write_intents(&dests)?, Vec::new());
            assert_eq!(fx.held()?, vec![true, true]);
            assert_eq!(deep_check(&fx).await?.missing, 0);
        }

        Ok(())
    }

    /// Every destination of the backup in `fx` is removed and added again, the
    /// first with the blobs it had, the others emptied: nothing is counted
    /// anywhere.
    async fn add_every_destination_again(fx: &Fixture, id: &ContentId) -> Result<()> {
        let dests: Vec<&Path> = fx.dests.iter().map(PathBuf::as_path).collect();
        for index in 1..dests.len() {
            fx.store(index)?.remove(id).await?;
        }
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[])?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &dests)?;
        assert_eq!(fx.held()?, vec![false; dests.len()]);
        Ok(())
    }

    /// A destination added again with the blob on record still there is not
    /// sealed for again, by a run or a repair: the blob is taken where it is,
    /// under the key on record, and copied from there to a destination that
    /// lacks it. Sealing the content again would part the blob from its key.
    #[tokio::test]
    async fn a_destination_added_again_keeps_its_blobs() -> Result<()> {
        for by_run in [true, false] {
            let fx = setup(2).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            let key = fx.catalog()?.wrapped_content_key(&id)?;
            let blob = fx.store(0)?.get(&id).await?;
            add_every_destination_again(&fx, &id).await?;

            if by_run {
                run_again(&fx).await?;
            } else {
                let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
                assert_eq!(report.troubles, Vec::<String>::new());
                assert_eq!(report.repaired_by_reseal, 0);
            }
            assert_eq!(
                fx.catalog()?.wrapped_content_key(&id)?,
                key,
                "by run: {by_run}"
            );
            assert_eq!(fx.store(0)?.get(&id).await?, blob);
            assert_eq!(fx.store(1)?.get(&id).await?, blob);
            assert_eq!(fx.held()?, vec![true, true], "by run: {by_run}");
            assert_eq!(deep_check(&fx).await?.missing, 0);
        }

        Ok(())
    }

    /// A conflict on record whose object is the blob on record now (here, a
    /// proposal whose write found the old blob in place) is given up when it
    /// is looked at again: the blob is taken where it is, under its key.
    #[tokio::test]
    async fn a_conflict_with_the_blob_on_record_is_given_up() -> Result<()> {
        for by_run in [true, false] {
            let fx = setup(1).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            let key = fx.catalog()?.wrapped_content_key(&id)?;
            add_every_destination_again(&fx, &id).await?;
            let catalog = fx.catalog()?;
            let first = catalog
                .destinations()?
                .first()
                .map(|destination| destination.id)
                .ok_or_else(|| anyhow!("no destination"))?;
            let other = seal_content(b"hello world", &catalog.public_key()?, &id.to_hex())?;
            let digest = BlobDigest::of(&other.blob);
            catalog.propose(
                &id,
                &SealedKey {
                    wrapped: &other.wrapped_key,
                    eph: &other.ephemeral_public_key,
                    digest,
                },
            )?;
            catalog.intend_write(&id, first, digest)?;
            let [intent] = <[WriteIntent; 1]>::try_from(catalog.write_intents(&[first])?)
                .map_err(|_| anyhow!("not one write"))?;
            catalog.resolve_intent(&intent, crate::db::sqlite::IntentFound::Foreign)?;

            if by_run {
                run_again(&fx).await?;
            } else {
                verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            }
            assert_eq!(fx.catalog()?.write_intents(&[first])?, Vec::new());
            assert_eq!(
                fx.catalog()?.wrapped_content_key(&id)?,
                key,
                "by run: {by_run}"
            );
            assert_eq!(fx.held()?, vec![true], "by run: {by_run}");
        }

        Ok(())
    }

    /// The generations named in `dir` (`heads` or `catalog`) of the backup's
    /// namespace at destination `dest`, in order.
    fn generations_at(fx: &Fixture, dest: usize, dir: &str) -> Result<Vec<u64>> {
        let path = crate::engine::testing::namespace_dir(
            fx.dests
                .get(dest)
                .ok_or_else(|| anyhow!("no destination {dest}"))?,
        )?
        .join(dir);
        let mut generations = match fs::read_dir(&path) {
            Ok(entries) => entries
                .map(|entry| Ok(entry?.file_name().to_string_lossy().parse::<u64>()?))
                .collect::<Result<Vec<_>>>()?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(err.into()),
        };
        generations.sort_unstable();
        Ok(generations)
    }

    /// The credit of each destination, in the order they were added.
    fn acked(fx: &Fixture) -> Result<Vec<i64>> {
        Ok(fx
            .catalog()?
            .destinations()?
            .iter()
            .map(|destination| destination.heads.acked_gen)
            .collect())
    }

    /// What the publication directory keeps.
    fn kept(fx: &Fixture) -> Result<Vec<String>> {
        let directory = crate::engine::publish::publication_dir(&fx.cfg, "t");
        let mut names = fs::read_dir(directory)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// Whether the latest version is sealed at each destination.
    fn sealed(fx: &Fixture) -> Result<Vec<bool>> {
        let catalog = fx.catalog()?;
        let latest = catalog
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        Ok(catalog
            .version_seals(latest)?
            .iter()
            .map(|seal| seal.sealed)
            .collect())
    }

    /// Put `bytes` at destination `dest` as the object `name` of the backup's
    /// namespace (`catalog/7`), as another host could have.
    fn put_object(fx: &Fixture, dest: usize, name: &str, bytes: &[u8]) -> Result<()> {
        let path = crate::engine::testing::namespace_dir(
            fx.dests
                .get(dest)
                .ok_or_else(|| anyhow!("no destination {dest}"))?,
        )?
        .join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Every run publishes the catalog at each destination: a generation of
    /// its own, whose head names the destination and the sealed catalog,
    /// which opens with the mnemonic to the catalog that has the version. The
    /// destinations are then credited with it, and the version is sealed
    /// there; nothing stays kept. A dry run publishes nothing.
    #[tokio::test]
    async fn a_run_publishes_the_catalog_at_every_destination() -> Result<()> {
        use crate::{
            engine::published::{Head, open_catalog},
            storage::Generation,
        };

        let fx = setup(2).await?;
        let catalog = fx.catalog()?;
        let latest = catalog
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        for dest in 0..2 {
            assert_eq!(generations_at(&fx, dest, "heads")?, vec![1]);
            assert_eq!(generations_at(&fx, dest, "catalog")?, vec![1]);
        }
        assert_eq!(acked(&fx)?, vec![1, 1]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());

        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.first().ok_or_else(|| anyhow!("no destination"))?,
        )?;
        let key = &*fx.keys.catalog_key;
        let head = Head::decode(
            key,
            &fs::read(namespace.join("heads/1"))?,
            Generation::new(1)?,
        )?;
        let sealed_catalog = fs::read(namespace.join("catalog/1"))?;
        assert_eq!(head.version, u64::try_from(latest)?);
        let ident = catalog
            .destinations()?
            .first()
            .and_then(|destination| destination.ident)
            .ok_or_else(|| anyhow!("no identity"))?;
        assert_eq!(head.destination, ident);
        assert_eq!(
            BlobDigest::of(&sealed_catalog),
            BlobDigest {
                len: head.catalog_len,
                hash: head.catalog_digest
            }
        );
        let private_key = crate::utils::crypto::backup_keys(&fx.mnemonic)?.private_key;
        let opened = open_catalog(
            &Spooled::of(sealed_catalog),
            &private_key,
            key,
            Generation::new(1)?,
            Vec::new(),
        )?;
        let file = fx.cfg.join("opened.db");
        fs::write(&file, opened)?;
        assert_eq!(
            SqliteCatalog::open_to_read(&file)?.latest_version()?,
            Some(latest)
        );

        run_again(&fx).await?;
        for dest in 0..2 {
            assert_eq!(generations_at(&fx, dest, "heads")?, vec![1, 2]);
        }
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);

        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: true,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await?;
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);

        Ok(())
    }

    /// A publication that one destination did not get (its head could not be
    /// written there) is kept, and taken up by the next command: a repair
    /// that changes nothing else confirms it there, credits the destination,
    /// lets the kept catalog go, and makes no new generation.
    #[tokio::test]
    async fn a_publication_that_did_not_reach_a_destination_is_taken_up() -> Result<()> {
        let fx = setup(2).await?;
        let heads = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?
        .join("heads");
        if !deny_writes(&heads)? {
            return Ok(());
        }
        let ran = run_again(&fx).await;
        allow_writes(&heads)?;
        let result = ran?;
        let outcomes: Vec<bool> = result
            .destinations
            .iter()
            .map(|report| {
                matches!(
                    &report.outcome,
                    crate::engine::run::DestinationOutcome::Failed(reason)
                        if reason.contains("cannot publish generation 2")
                )
            })
            .collect();
        assert_eq!(outcomes, vec![false, true]);
        assert_eq!(acked(&fx)?, vec![2, 1]);
        assert_eq!(sealed(&fx)?, vec![true, false]);
        assert_eq!(kept(&fx)?, vec!["2.catalog".to_string()]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 2]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());

        Ok(())
    }

    /// A pending publication whose kept catalog is lost is given up, its
    /// generation with it: the destinations that did not confirm it get a new
    /// one, under the next generation.
    #[tokio::test]
    async fn a_lost_kept_catalog_gives_its_publication_up() -> Result<()> {
        let fx = setup(2).await?;
        let heads = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?
        .join("heads");
        if !deny_writes(&heads)? {
            return Ok(());
        }
        let ran = run_again(&fx).await;
        allow_writes(&heads)?;
        ran?;
        fs::remove_file(crate::engine::publish::publication_dir(&fx.cfg, "t").join("2.catalog"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2, 3]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 3]);
        assert_eq!(acked(&fx)?, vec![3, 3]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());

        Ok(())
    }

    /// A pending publication that cannot be taken up at a destination (another
    /// object has the name of its catalog there) is told only until a newer
    /// one reaches the destination: then nothing of it is owed, it is settled,
    /// and its kept catalog goes.
    #[tokio::test]
    async fn a_newer_publication_takes_the_place_of_one_left_pending() -> Result<()> {
        let fx = setup(2).await?;
        let heads = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?
        .join("heads");
        if !deny_writes(&heads)? {
            return Ok(());
        }
        let ran = run_again(&fx).await;
        allow_writes(&heads)?;
        ran?;
        assert_eq!(kept(&fx)?, vec!["2.catalog".to_string()]);
        let catalog = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?
        .join("catalog/2");
        fs::remove_file(&catalog)?;
        put_object(&fx, 1, "catalog/2", b"not the catalog of generation 2")?;

        let result = run_again(&fx).await?;
        let outcomes: Vec<bool> = result
            .destinations
            .iter()
            .map(|report| report.outcome == crate::engine::run::DestinationOutcome::Supplied)
            .collect();
        assert_eq!(outcomes, vec![true, true]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 3]);
        assert_eq!(acked(&fx)?, vec![3, 3]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());
        assert_eq!(
            fs::read(&catalog)?,
            b"not the catalog of generation 2",
            "an object that was not written is left as it is"
        );

        Ok(())
    }

    /// An object at the name of a catalog is no evidence of anything (it does
    /// not raise the generation a publication takes, also one at the last
    /// generation there is). Where it is in the way of a publication, it is a
    /// conflict there alone: it is left as it is, the other destination is
    /// published at, and the next publication takes another name.
    #[tokio::test]
    async fn an_object_at_the_name_of_a_catalog_holds_back_only_its_destination() -> Result<()> {
        let fx = setup(2).await?;
        let last = crate::db::sqlite::GENERATION_MAX;
        put_object(&fx, 0, "catalog/2", b"left by another host")?;
        put_object(
            &fx,
            1,
            &format!("catalog/{}", last - 1),
            b"one below the last",
        )?;
        put_object(&fx, 1, &format!("catalog/{last}"), b"the last one")?;

        let result = run_again(&fx).await?;
        let outcomes: Vec<bool> = result
            .destinations
            .iter()
            .map(|report| {
                matches!(
                    &report.outcome,
                    crate::engine::run::DestinationOutcome::Failed(reason)
                        if reason.contains("another object has its name there")
                )
            })
            .collect();
        assert_eq!(outcomes, vec![true, false]);
        assert_eq!(acked(&fx)?, vec![1, 2]);
        assert_eq!(sealed(&fx)?, vec![false, true]);

        run_again(&fx).await?;
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 3]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 2, 3]);
        assert_eq!(acked(&fx)?, vec![3, 3]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());
        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.first().ok_or_else(|| anyhow!("no destination"))?,
        )?;
        assert_eq!(
            fs::read(namespace.join("catalog/2"))?,
            b"left by another host"
        );

        Ok(())
    }

    /// The catalog published at a destination is checked like a blob copy:
    /// one that is gone (or, with `--deep`, has other bytes of its length)
    /// makes a check fail, since the versions it seals cannot be recovered
    /// from there alone. A repair takes the seals off and publishes the
    /// catalog there again.
    #[tokio::test]
    async fn a_published_catalog_that_is_lost_is_published_again() -> Result<()> {
        let fx = setup(2).await?;
        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?;
        let catalog = namespace.join("catalog/1");

        // Other bytes of the same length: only a check that reads them sees it.
        let mut bytes = fs::read(&catalog)?;
        if let Some(byte) = bytes.last_mut() {
            *byte ^= 1;
        }
        fs::remove_file(&catalog)?;
        fs::write(&catalog, &bytes)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        let report = deep_check(&fx).await?;
        assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);
        assert!(
            report
                .lost_catalogs
                .iter()
                .all(|lost| lost.contains("catalog 1 is damaged")),
            "{:?}",
            report.lost_catalogs
        );

        fs::remove_file(&catalog)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert!(
            report
                .lost_catalogs
                .iter()
                .all(|lost| lost.contains("catalog 1 is gone")),
            "{:?}",
            report.lost_catalogs
        );
        assert_eq!(report.lost_catalogs.len(), 1);
        assert_eq!(sealed(&fx)?, vec![true, true], "a check records nothing");

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.republished.len(), 1);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);
        assert_eq!(generations_at(&fx, 1, "catalog")?, vec![2]);
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);

        let report = deep_check(&fx).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());

        Ok(())
    }

    /// A catalog that a repair could not publish again where the one there
    /// was lost is still lacking: the repair says so, and so does every check
    /// after it, until a publication reaches the destination.
    #[tokio::test]
    async fn a_catalog_that_could_not_be_published_again_is_still_lacking() -> Result<()> {
        let fx = setup(2).await?;
        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?;
        fs::remove_file(namespace.join("catalog/1"))?;
        let catalogs = namespace.join("catalog");
        if !deny_writes(&catalogs)? {
            return Ok(());
        }
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        let checked = verify(&fx.cfg, "t", None, None).await;
        allow_writes(&catalogs)?;
        let repaired = repaired?;
        assert_eq!(repaired.republished, Vec::<String>::new());
        assert_eq!(repaired.lost_catalogs.len(), 1);
        assert!(
            repaired
                .troubles
                .iter()
                .any(|trouble| trouble.contains("cannot publish generation 2")),
            "{:?}",
            repaired.troubles
        );
        assert_eq!(acked(&fx)?, vec![2, 0]);
        assert_eq!(sealed(&fx)?, vec![true, false]);
        let checked = checked?;
        assert_eq!(
            checked.lost_catalogs.len(),
            1,
            "{:?}",
            checked.lost_catalogs
        );
        assert!(
            checked
                .lost_catalogs
                .iter()
                .all(|lost| lost.contains("no catalog published there has the latest version")),
            "{:?}",
            checked.lost_catalogs
        );

        // The publication that did not go through there is taken up.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());
        let checked = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(checked.lost_catalogs, Vec::<String>::new());

        Ok(())
    }

    /// A destination whose head is gone, or damaged, is refused by a repair;
    /// the catalog it published there is looked at all the same, and the
    /// credit that rested on it is taken off: the versions are not sealed
    /// there any more.
    #[tokio::test]
    async fn a_refused_destination_whose_head_is_lost_loses_its_seals() -> Result<()> {
        for damage in [false, true] {
            let fx = setup(2).await?;
            let head = crate::engine::testing::namespace_dir(
                fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
            )?
            .join("heads/1");
            if damage {
                let mut bytes = fs::read(&head)?;
                if let Some(byte) = bytes.first_mut() {
                    *byte ^= 1;
                }
                fs::remove_file(&head)?;
                fs::write(&head, bytes)?;
            } else {
                fs::remove_file(&head)?;
            }
            let report = verify_to(
                &fx.cfg,
                "t",
                Some(fx.lock()?),
                Some(fx.keys.clone()),
                Depth::Bytes,
                None,
            )
            .await?;
            assert!(
                report
                    .troubles
                    .iter()
                    .any(|trouble| trouble.contains("nothing there was checked or repaired")),
                "{:?}",
                report.troubles
            );
            assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);
            assert_eq!(acked(&fx)?, vec![1, 0]);
            assert_eq!(sealed(&fx)?, vec![true, false]);
        }

        Ok(())
    }

    /// Two disks swapped are refused by a repair for their markers, and what
    /// each holds is not taken for the other's: the credits stay, and once
    /// the disks are back in place, nothing is lacking.
    #[tokio::test]
    async fn swapped_disks_keep_their_credits() -> Result<()> {
        let fx = setup(2).await?;
        let [one, two] = [0, 1].map(|index| fx.dests.get(index).cloned());
        let (Some(one), Some(two)) = (one, two) else {
            return Err(anyhow!("no destinations"));
        };
        let aside = fx.cfg.join("aside");
        fs::rename(&one, &aside)?;
        fs::rename(&two, &one)?;
        fs::rename(&aside, &two)?;
        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(acked(&fx)?, vec![1, 1]);
        fs::rename(&one, &aside)?;
        fs::rename(&two, &one)?;
        fs::rename(&aside, &two)?;

        let report = deep_check(&fx).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(sealed(&fx)?, vec![true, true]);

        Ok(())
    }

    /// A lost catalog that the publication taken up before the checks
    /// replaces is put right: the repair says so, and succeeds.
    #[tokio::test]
    async fn a_lost_catalog_replaced_by_a_pending_publication_is_put_right() -> Result<()> {
        let fx = setup(2).await?;
        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?;
        let heads = namespace.join("heads");
        if !deny_writes(&heads)? {
            return Ok(());
        }
        let ran = run_again(&fx).await;
        allow_writes(&heads)?;
        ran?;
        assert_eq!(acked(&fx)?, vec![2, 1]);
        fs::remove_file(namespace.join("catalog/1"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.republished.len(), 1, "{:?}", report.lost_catalogs);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);

        Ok(())
    }

    /// A destination that is removed changes what the others hold on record,
    /// not what can be recovered from them: a check finds nothing lacking at
    /// the one that is left. One that is added lacks the latest version
    /// until a run supplies it.
    #[tokio::test]
    async fn a_check_tells_what_cannot_be_recovered_not_what_is_stale() -> Result<()> {
        let fx = setup(2).await?;
        let first = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[first.as_path()])?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());

        let added = fx.cfg.join("added");
        crate::engine::testing::set_destinations(
            &fx.cfg,
            "t",
            &[first.as_path(), added.as_path()],
        )?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);
        assert!(
            report
                .lost_catalogs
                .iter()
                .all(|lost| lost.starts_with(&added.to_string_lossy().into_owned())),
            "{:?}",
            report.lost_catalogs
        );

        Ok(())
    }

    /// A repair whose temporary directory cannot be used fails before it
    /// records anything, also the loss of a published catalog.
    #[tokio::test]
    async fn a_repair_without_its_temporary_directory_records_nothing() -> Result<()> {
        let fx = setup(2).await?;
        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?;
        fs::remove_file(namespace.join("catalog/1"))?;
        let missing = fx.cfg.join("no such directory");
        let repaired = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Size,
            Some(&missing),
        )
        .await;
        assert!(repaired.is_err());
        assert_eq!(acked(&fx)?, vec![1, 1]);

        Ok(())
    }

    /// What a write that was stopped left in a destination's staging place
    /// goes when a run or a repair admits the destination; a file that is
    /// still written to stays.
    #[tokio::test]
    async fn what_a_stopped_write_left_in_staging_goes() -> Result<()> {
        for by_run in [true, false] {
            let fx = setup(1).await?;
            let tmp = crate::engine::testing::namespace_dir(
                fx.dests.first().ok_or_else(|| anyhow!("no destination"))?,
            )?
            .join(".tmp");
            let left = tmp.join(".1.123.0.tmp");
            std::fs::File::create(&left)?
                .set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(25))?;
            let fresh = tmp.join(".1.123.1.tmp");
            fs::write(&fresh, b"still written")?;
            if by_run {
                run_again(&fx).await?;
            } else {
                verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            }
            assert!(!left.exists());
            assert!(fresh.exists());
        }
        Ok(())
    }

    /// A sample counts everything and keeps the first of it in order, however
    /// much there is and in whatever order it comes.
    #[test]
    fn a_sample_keeps_the_first_and_counts_the_rest() {
        let mut sample = Sample::default();
        assert!(sample.is_empty());
        let all = Sample::KEPT * 3;
        for n in (0..all).rev() {
            sample.push(format!("{n:04}"));
        }
        assert_eq!(sample.len(), all);
        assert_eq!(sample.more(), all - Sample::KEPT);
        let first: Vec<String> = (0..Sample::KEPT).map(|n| format!("{n:04}")).collect();
        assert_eq!(sample.as_slice(), first.as_slice());
        assert_ne!(sample, first);
        assert_eq!(Sample::from(first.clone()), first);
    }

    /// What is in place of a kept catalog and cannot be it (a link) gives its
    /// publication up, as a kept catalog that is gone does: it holds back
    /// nothing else (here the repair of a blob at the other destination). A
    /// kept catalog that nothing waits for any more (a command stopped before
    /// it let it go) is let go by the next command that publishes.
    #[tokio::test]
    async fn what_cannot_be_a_kept_catalog_gives_its_publication_up() -> Result<()> {
        let fx = setup(2).await?;
        let heads = crate::engine::testing::namespace_dir(
            fx.dests.get(1).ok_or_else(|| anyhow!("no destination"))?,
        )?
        .join("heads");
        if !deny_writes(&heads)? {
            return Ok(());
        }
        let ran = run_again(&fx).await;
        allow_writes(&heads)?;
        ran?;
        let directory = crate::engine::publish::publication_dir(&fx.cfg, "t");
        let kept_file = directory.join("2.catalog");
        let target = fx.cfg.join("kept elsewhere");
        fs::rename(&kept_file, &target)?;
        std::os::unix::fs::symlink(&target, &kept_file)?;
        // Left behind by a command that settled its publication and stopped.
        fs::write(directory.join("1.catalog"), b"settled")?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 3]);
        assert_eq!(acked(&fx)?, vec![3, 3]);
        assert_eq!(kept(&fx)?, Vec::<String>::new());
        assert!(target.exists(), "what a link leads to is left as it is");

        Ok(())
    }

    /// A repair that seals a content again replaces its key, which takes off
    /// every seal (the catalogs published so far hold the old key); the
    /// catalog it publishes puts them back. A repair that changes nothing
    /// publishes nothing.
    #[tokio::test]
    async fn a_key_replaced_by_a_repair_is_published() -> Result<()> {
        let fx = setup(2).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1]);

        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        for dest in 0..2 {
            fx.store(dest)?.remove(&id).await?;
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);

        Ok(())
    }

    /// A check writes nothing to the catalog, so it works on one that cannot
    /// be written; a repair does not.
    #[tokio::test]
    async fn a_check_reads_a_catalog_that_cannot_be_written() -> Result<()> {
        let fx = build(&[("a.txt", b"hello")], 1, false).await?;
        let unwritable = crate::engine::testing::Unwritable::new(&fx.cfg)?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.content_ids, report.missing), (1, 0));

        // The same check is all a repair does here, and it has to write.
        assert!(
            verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone()))
                .await
                .is_err()
        );
        drop(unwritable);
        Ok(())
    }

    /// A repair records what it found and what it did; a check records nothing.
    #[tokio::test]
    async fn a_repair_updates_the_recorded_states() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let uploaded = vec![state("uploaded", true, false); 2];
        assert_eq!(fx.copies(&id)?, uploaded);
        assert_eq!(fx.held()?, vec![true, true]);

        // A check finds the lost blob and leaves the record as it is.
        fx.store(0)?.remove(&id).await?;
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);
        assert_eq!(fx.copies(&id)?, uploaded);

        // A repair restores it: that copy was written now, the other one was
        // found in place.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("verified", true, true)
            ]
        );
        assert_eq!(fx.held()?, vec![true, true]);

        // Nothing to repair: every copy is found in place.
        verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(fx.copies(&id)?, vec![state("verified", true, true); 2]);

        Ok(())
    }

    /// A blob that is lost for good is no longer counted as stored, and the
    /// version that needs it is no longer sealed where it was lost. A run then
    /// stores it again if the file is back.
    #[tokio::test]
    async fn a_blob_lost_for_good_takes_the_seal_off_its_versions() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world"), ("b.txt", b"kept")], 2, false).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let kept = blake3_keyed_bytes(b"kept", &fx.naming_key);

        // Gone from both destinations, and the source file with it.
        fx.store(0)?.remove(&id).await?;
        fx.store(1)?.remove(&id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);
        assert_eq!(fx.copies(&id)?, vec![state("pending", false, false); 2]);
        assert_eq!(fx.copies(&kept)?, vec![state("verified", true, true); 2]);
        assert_eq!(fx.held()?, vec![false, false]);

        // The file comes back with the same content: the next run stores it, and
        // the first version is restorable again.
        fs::write(fx.src.join("a.txt"), b"hello world")?;
        let first = fx
            .catalog()?
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await?;
        assert_eq!(fx.copies(&id)?, vec![state("uploaded", true, false); 2]);
        let seals = fx.catalog()?.version_seals(first)?;
        assert!(seals.iter().all(|seal| seal.held_at.is_some()));
        for i in 0..2 {
            assert_eq!(
                decrypt_blob(&fx.catalog()?, &fx.store(i)?, &fx.mnemonic, &id).await?,
                b"hello world"
            );
        }

        Ok(())
    }

    /// Makes a directory read-only. `false` means that it can be written to all
    /// the same (a privileged user): there is nothing to test then.
    fn deny_writes(dir: &Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
        let probe = dir.join("probe");
        let denied = fs::write(&probe, b"").is_err();
        if !denied {
            fs::remove_file(&probe)?;
        }
        Ok(denied)
    }

    fn allow_writes(dir: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    /// The disk of a destination is away, and another disk is where it was,
    /// with an empty directory of the backup; the other destination lost the
    /// blob. A repair does not take that disk for the destination on record:
    /// nothing there is looked at or written, its copy stays on record and keeps
    /// its key, and the blob is not sealed again under a new one. When the disk
    /// is back, the blob is copied from it.
    #[tokio::test]
    async fn a_destination_that_is_not_admitted_keeps_its_copy_and_its_key() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let dest = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let away = dest.with_extension("away");
        fs::rename(dest, &away)?;
        fs::create_dir(dest)?;
        let namespace = make_namespace(dest, &fx.catalog()?)?;
        fx.store(1)?.remove(&id).await?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|trouble| trouble.contains("holds no marker")),
            "{:?}",
            report.troubles
        );
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("pending", false, false)
            ]
        );
        assert!(fs::read_dir(&namespace)?.next().is_none());

        // The disk is back: the blob is copied from it, under the same key.
        fs::remove_dir_all(dest)?;
        fs::rename(&away, dest)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(fx.held()?, vec![true, true]);
        for store in [fx.store(0)?, fx.store(1)?] {
            assert_eq!(
                decrypt_blob(&fx.catalog()?, &store, &fx.mnemonic, &id).await?,
                b"hello world"
            );
        }

        Ok(())
    }

    /// A repair that can store the re-sealed blob nowhere keeps the key the
    /// catalog has: nothing was stored under a new one.
    #[tokio::test]
    async fn a_reseal_that_is_stored_nowhere_keeps_the_key() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let blob = blob_path(&fx, 0, &id)?;
        fs::remove_file(&blob)?;
        let shard = blob.parent().ok_or_else(|| anyhow!("no shard"))?;
        if !deny_writes(shard)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        assert_eq!(repaired?.troubles.len(), 1);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        // The copy that is gone no longer counts.
        assert_eq!(fx.copies(&id)?, vec![state("pending", false, false)]);
        assert_eq!(fx.held()?, vec![false]);

        Ok(())
    }

    /// Makes a file or directory inaccessible. `false` means that it can be read
    /// all the same (a privileged user): there is nothing to test then.
    fn deny_access(path: &Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
        Ok(if path.is_dir() {
            fs::read_dir(path).is_err()
        } else {
            fs::read(path).is_err()
        })
    }

    fn blob_path(fx: &Fixture, dest: usize, id: &ContentId) -> Result<PathBuf> {
        crate::engine::testing::blob_path(
            fx.dests
                .get(dest)
                .ok_or_else(|| anyhow!("no destination {dest}"))?,
            id,
        )
    }

    /// A recorded copy that cannot be read now is not lost: its record stays,
    /// the blob is not sealed again over it, and once it can be read it is the
    /// copy the other destination is repaired from. The source file is gone, so
    /// that copy is all there is.
    #[tokio::test]
    async fn a_copy_that_cannot_be_read_now_keeps_its_record() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        fx.store(1)?.remove(&id).await?;
        let only_copy = blob_path(&fx, 0, &id)?;
        if !deny_access(&only_copy)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&only_copy)?;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot read")),
            "{troubles:?}"
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("pending", false, false)
            ]
        );
        assert_eq!(fx.held()?, vec![true, false]);

        // Readable again: the other destination gets its copy from it.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.repaired_by_copy, report.unrecoverable.len()),
            (1, 0)
        );
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    /// A destination that cannot be looked at says nothing about its copy: the
    /// record of it stays. What another destination is seen to have lost is
    /// recorded all the same, and the blob is not sealed again meanwhile.
    #[tokio::test]
    async fn a_destination_that_cannot_be_looked_at_is_left_as_recorded() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let shard = blob_path(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let checked = verify(&fx.cfg, "t", None, None).await;
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&shard)?;
        assert_eq!(checked?.troubles.len(), 1);
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot look for")),
            "{troubles:?}"
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("uploaded", true, false)
            ]
        );
        assert_eq!(fx.held()?, vec![false, true]);
        assert!(!fx.store(0)?.exists(&id).await?);

        // Visible again: its copy repairs the other destination.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(fx.held()?, vec![true, true]);

        Ok(())
    }

    /// A destination whose disk is not mounted is one that cannot be looked
    /// at, not one that lost its blobs: a repair keeps its copies on record and
    /// the key that opens them, and does not seal the content again while the
    /// other destination lacks it. Mounted again, it repairs the other one.
    #[tokio::test]
    async fn a_destination_that_is_not_mounted_keeps_its_copies() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let mounted = fx.dests.first().ok_or_else(|| anyhow!("no dest0"))?.clone();
        let away = mounted.with_file_name("away");
        fs::rename(&mounted, &away)?;
        // What an unmounted disk leaves: its mount point, empty.
        fs::create_dir(&mounted)?;
        fx.store(1)?.remove(&id).await?;
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(
            repaired
                .troubles
                .iter()
                .any(|trouble| trouble.contains("is its disk mounted?")),
            "{:?}",
            repaired.troubles
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("pending", false, false)
            ]
        );
        assert_eq!(fs::read_dir(&mounted)?.count(), 0);

        fs::remove_dir(&mounted)?;
        fs::rename(&away, &mounted)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(fx.held()?, vec![true, true]);

        Ok(())
    }

    /// A check that began to go through the contents before the latest
    /// version was completed does not stand for that version, nor for one
    /// that a destination no longer holds by a loss recorded meanwhile: it
    /// tells so, and fails. One that went through them all with it tells
    /// nothing.
    #[tokio::test]
    async fn a_version_completed_during_a_check_is_not_vouched_for() -> Result<()> {
        let fx = setup(1).await?;
        let catalog = fx.catalog()?;
        let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
        let latest = catalog.latest_version()?;
        let told = |latest: Option<i64>| {
            let (catalog, stores) = (&catalog, &stores);
            async move {
                let mut report = VerifyReport::of(1, 0);
                let mut began = Began::of(catalog, &catalog.destinations()?)?;
                began.latest = latest;
                published_last(
                    catalog,
                    (stores, stores.iter()),
                    Depth::Size,
                    &began,
                    &mut report,
                )
                .await?;
                anyhow::Ok((report.troubles, report.lost_catalogs))
            }
        };
        assert_eq!(told(latest).await?, (Sample::default(), Vec::new()));
        let (troubles, lost) = told(None).await?;
        assert!(
            matches!(troubles.as_slice(), [said] if said.contains("was completed while the check")),
            "{troubles:?}"
        );
        assert_eq!(lost, Vec::<String>::new());

        // A copy that a repair records lost while the check goes on takes the
        // version off what the destination holds: the check does not vouch
        // for it either.
        let began = Began::of(&catalog, &catalog.destinations()?)?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let dest_id = stores
            .first()
            .map(|dest| dest.id)
            .ok_or_else(|| anyhow!("no store"))?;
        catalog.record_copy_states(&[(id, dest_id, CopyState::Lost)])?;
        let mut report = VerifyReport::of(1, 0);
        published_last(
            &catalog,
            (&stores, stores.iter()),
            Depth::Size,
            &began,
            &mut report,
        )
        .await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|said| said.contains("was recorded lost while the check went on")),
            "{:?}",
            report.troubles
        );

        // A destination added while the check goes on was not looked at, also
        // one added after the destinations to look at were read and before
        // the contents were gone through.
        let configured = catalog.destinations()?;
        let other = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let added = other.with_file_name("added");
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[other, &added])?;
        let began = Began::of(&catalog, &configured)?;
        let mut report = VerifyReport::of(1, 0);
        published_last(
            &catalog,
            (&stores, stores.iter()),
            Depth::Size,
            &began,
            &mut report,
        )
        .await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|said| said.contains("destinations were changed")),
            "{:?}",
            report.troubles
        );
        Ok(())
    }

    /// What a check tells of `content` as its page had it: how many copies
    /// are missing and damaged.
    async fn told(
        catalog: &SqliteCatalog,
        content: &ContentToCheck,
        depth: Depth,
        stores: &[Dest],
    ) -> (usize, usize) {
        let outcome = check_content(as_checked(content, depth), stores, None).await;
        let outcomes = if outcome.lacks() {
            check_again(catalog, i64::MIN, vec![(content, outcome)], depth, stores).await
        } else {
            vec![outcome]
        };
        outcomes.iter().fold((0, 0), |(missing, damaged), outcome| {
            (missing + outcome.missing, damaged + outcome.damaged)
        })
    }

    /// A content whose record changed after its page was read (a repair or a
    /// run stored it again meanwhile) is checked once more by a check, as it
    /// is on record now: a copy of the new blob is not damaged, and one that
    /// is lacking still is.
    #[tokio::test]
    async fn a_check_goes_by_a_record_that_changed_since_its_page() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
        let (page, _) = catalog.contents_page(i64::MIN, 10, None)?;
        let now = page
            .into_iter()
            .find(|content| content.id == id)
            .ok_or_else(|| anyhow!("the content is not checked"))?;
        let digest = now.digest.ok_or_else(|| anyhow!("no digest"))?;
        // As the page had it: another blob of the content, of another size.
        let stale = ContentToCheck {
            digest: Some(BlobDigest {
                len: digest.len + 1,
                hash: [9; 32],
            }),
            ..now.clone()
        };
        for depth in [Depth::Size, Depth::Bytes] {
            assert_eq!(told(&catalog, &stale, depth, &stores).await, (0, 0));
        }

        // A copy that is gone is missing all the same, by the record as the
        // page has it or as it is now.
        fx.store(0)?.remove(&id).await?;
        assert_eq!(told(&catalog, &stale, Depth::Size, &stores).await, (1, 0));
        assert_eq!(told(&catalog, &now, Depth::Size, &stores).await, (1, 0));
        Ok(())
    }

    /// What a repair writes is on record as soon as it is written, not when the
    /// whole repair ends: a repair that is stopped after it leaves nothing to
    /// find again. Only the seals are left to the end, and a repair that did
    /// not get there leaves them to the next one.
    #[tokio::test]
    async fn a_repaired_copy_is_recorded_at_once() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let catalog = fx.catalog()?;
        let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
        let holders: Vec<i64> = stores.iter().map(|dest| dest.id).collect();

        // The check of this one content, as a repair runs it.
        let recorder = Recorder::new(catalog.clone(), Arc::new(fx.lock()?));
        let outcome = check_content(
            Content {
                id: &id,
                holders: &holders,
                owed: true,
                digest: catalog.blob_digest(&id)?,
                depth: Depth::Size,
                sources: &[],
            },
            &stores,
            Some(Repair {
                catalog: &catalog,
                recorder: &recorder,
                public_key: catalog.public_key()?,
                naming_key: &fx.naming_key,
                scratch: &Scratch::new(&fx.cfg),
            }),
        )
        .await;
        drop(recorder);

        assert!(outcome.failure.is_none());
        assert_eq!(outcome.repaired_by_copy, 1);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("uploaded", true, false)
            ]
        );
        // The mark of the copy that was found in place, and the seal of the
        // destination that was repaired, are left to the end of the repair.
        assert_eq!(outcome.verified.len(), 1);
        assert_eq!(fx.held()?, vec![false, true]);

        // The repair after one that stopped here has nothing to store, and seals.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 0));
        assert_eq!(fx.held()?, vec![true, true]);

        Ok(())
    }

    /// A recorded copy that is gone stops counting when a repair sees that,
    /// not when it is done with the blob: a repair that is stopped while it
    /// waits for the next destination has it on record. A check records nothing.
    #[tokio::test]
    async fn a_copy_that_is_gone_stops_counting_when_it_is_seen() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let catalog = fx.catalog()?;
        let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
        let first = stores.first().ok_or_else(|| anyhow!("no destination"))?;
        let uploaded = state("uploaded", true, false);
        let blob_id = BlobId::of(&id);
        // A copy is looked for under the digest on record: it names the
        // object at a destination that names blobs by their encoding.
        let digest = catalog.blob_digest(&id)?;
        assert!(digest.is_some());
        let look = |repair| Look {
            repair,
            content: id,
            id: &blob_id,
            digest,
            depth: Depth::Size,
        };

        assert!(matches!(look(None).at(first).await?, Found::Gone));
        assert_eq!(fx.copies(&id)?, vec![uploaded.clone(), uploaded.clone()]);

        let recorder = Recorder::new(catalog.clone(), Arc::new(fx.lock()?));
        let repair = Repair {
            catalog: &catalog,
            recorder: &recorder,
            public_key: catalog.public_key()?,
            naming_key: &fx.naming_key,
            scratch: &Scratch::new(&fx.cfg),
        };
        assert!(matches!(look(Some(repair)).at(first).await?, Found::Gone));
        assert_eq!(
            fx.copies(&id)?,
            vec![state("pending", false, false), uploaded]
        );
        assert_eq!(fx.held()?, vec![false, true]);

        Ok(())
    }

    /// A copy that cannot be read is reported and holds back nothing else: the
    /// other blobs, more of them than are checked at a time, are all repaired by
    /// the same repair.
    #[tokio::test]
    async fn a_copy_that_cannot_be_read_does_not_hold_back_the_other_blobs() -> Result<()> {
        let files: Vec<(String, Vec<u8>)> = (0..300)
            .map(|n| (format!("f{n}.txt"), format!("content {n}").into_bytes()))
            .collect();
        let borrowed: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_slice()))
            .collect();
        let fx = build(&borrowed, 2, false).await?;
        // The second destination lost everything, and at the first one blob
        // cannot be read.
        let mut ids = Vec::new();
        for (_, contents) in &files {
            let id = blake3_keyed_bytes(contents, &fx.naming_key);
            fx.store(1)?.remove(&id).await?;
            ids.push(id);
        }
        let unreadable = blob_path(&fx, 0, ids.first().ok_or_else(|| anyhow!("no file"))?)?;
        if !deny_access(&unreadable)? {
            return Ok(());
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&unreadable)?;
        let report = report?;
        assert_eq!(
            (
                report.missing,
                report.repaired_by_copy,
                report.troubles.len()
            ),
            (300, 299, 1)
        );
        for id in ids.iter().skip(1) {
            assert!(fx.store(1)?.exists(id).await?);
        }

        Ok(())
    }

    /// Each copy is on record before the next one is written: of a blob that
    /// goes to two destinations, the first copy counts while the second is
    /// still to be made. The first copy of a blob that was sealed again comes
    /// with its key.
    #[tokio::test]
    async fn each_copy_is_on_record_before_the_next_is_written() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let blob = Spooled::of(fx.store(0)?.get(&id).await?);
        let catalog = fx.catalog()?;
        let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
        let recorder = Recorder::new(catalog.clone(), Arc::new(fx.lock()?));
        let repair = Repair {
            catalog: &catalog,
            recorder: &recorder,
            public_key: catalog.public_key()?,
            naming_key: &fx.naming_key,
            scratch: &Scratch::new(&fx.cfg),
        };
        let dest = |index: usize| stores.get(index).ok_or_else(|| anyhow!("no destination"));
        let lost = |index: usize| Ok::<_, anyhow::Error>((id, dest(index)?.id, CopyState::Lost));
        let (uploaded, pending) = (
            state("uploaded", true, false),
            state("pending", false, false),
        );

        // Gone at the second and the third destination, as a repair finds it.
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        catalog.record_copy_states(&[lost(1)?, lost(2)?])?;

        let mut outcome = ContentOutcome::default();
        assert!(store_copy(&mut outcome, repair, dest(1)?, &id, &blob).await?);
        assert_eq!(
            fx.copies(&id)?,
            vec![uploaded.clone(), uploaded.clone(), pending.clone()]
        );
        assert!(!fx.store(2)?.exists(&id).await?);

        // Gone everywhere, and sealed again: the key is proposed, and becomes
        // the content's with the first copy.
        let old_key = catalog.wrapped_content_key(&id)?;
        catalog.record_copy_states(&[lost(0)?, lost(1)?])?;
        let sources = [fx.src.join("a.txt")];
        let sealed = seal_from_source(repair, &id, &sources)
            .await?
            .ok_or_else(|| anyhow!("the source was not sealed"))?;
        assert_eq!(catalog.wrapped_content_key(&id)?, old_key);
        let key = FreshKey {
            wrapped: sealed.key.wrapped.clone(),
            eph: sealed.key.ephemeral_public_key,
            digest: sealed.blob.digest(),
        };
        assert_eq!(propose(&recorder, &id, key).await?, Ok(()));
        assert_eq!(catalog.wrapped_content_key(&id)?, old_key);

        assert!(store_copy(&mut outcome, repair, dest(2)?, &id, &sealed.blob).await?);
        assert_eq!(outcome.troubles, Vec::<String>::new());
        assert_ne!(catalog.wrapped_content_key(&id)?, old_key);
        assert_eq!(fx.copies(&id)?, vec![pending.clone(), pending, uploaded]);
        assert_eq!(
            decrypt_blob(&catalog, &fx.store(2)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    /// A copy on record at a destination that a repair cannot look at (an S3
    /// host that is not in s3m's config) is not known to be gone: the blob is
    /// not sealed again over it, which would part that copy from its key.
    #[tokio::test]
    async fn a_copy_where_the_repair_cannot_look_keeps_its_key() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world")], 1, true).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let bucket = catalog
            .destinations()?
            .into_iter()
            .find(|destination| destination.kind == crate::storage::DestinationKind::S3)
            .ok_or_else(|| anyhow!("no bucket"))?;
        // Enrolled, at a host s3m's config does not give.
        rusqlite::Connection::open(fx.cfg.join("t.db"))?.execute(
            "UPDATE Destinations SET ident = randomblob(16) WHERE dest_id = ?1",
            [bucket.id],
        )?;
        catalog.record_copy_states(&[(id, bucket.id, CopyState::Uploaded)])?;
        fx.store(0)?.remove(&id).await?;
        let key = catalog.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [unread, unopened]
                if unread.contains("cannot be read") && unopened.contains("is not in s3m's config")),
            "{troubles:?}"
        );
        assert_eq!(catalog.wrapped_content_key(&id)?, key);
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    /// A repair that fails at one destination still records what it found and
    /// what it wrote at the others.
    #[tokio::test]
    async fn a_repair_that_fails_half_way_records_what_it_did() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        // The third destination cannot take the blob back.
        let shard = fx
            .dests
            .get(2)
            .ok_or_else(|| anyhow!("no destination 2"))
            .and_then(|dest| crate::engine::testing::namespace_dir(dest))?
            .join(id.to_hex().get(0..2).ok_or_else(|| anyhow!("short id"))?)
            .join(id.to_hex().get(2..4).ok_or_else(|| anyhow!("short id"))?);
        if !deny_writes(&shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&shard)?;
        assert_eq!(repaired?.troubles.len(), 1);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("verified", true, true),
                state("uploaded", true, false),
                state("pending", false, false),
            ]
        );
        assert_eq!(fx.held()?, vec![true, true, false]);
        assert!(fx.store(1)?.exists(&id).await?);

        Ok(())
    }

    /// A directory where a blob should be is not the blob: that destination
    /// lacks it, and the others are repaired from one that holds it.
    #[tokio::test]
    async fn a_directory_in_place_of_a_blob_is_not_a_copy() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        // In the first destination a directory is where the blob was; the third
        // lost it.
        let blob = fx
            .dests
            .first()
            .ok_or_else(|| anyhow!("no destination 0"))
            .and_then(|dest| crate::engine::testing::namespace_dir(dest))?
            .join(id.to_hex().get(0..2).ok_or_else(|| anyhow!("short id"))?)
            .join(id.to_hex().get(2..4).ok_or_else(|| anyhow!("short id"))?)
            .join(id.to_hex());
        fs::remove_file(&blob)?;
        fs::create_dir(&blob)?;
        fx.store(2)?.remove(&id).await?;

        // The directory is in the way of the first destination's own repair,
        // which is the trouble; the third destination got its copy from the second.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.troubles.len(), report.repaired_by_copy), (1, 1));
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("verified", true, true),
                state("uploaded", true, false),
            ]
        );
        assert_eq!(fx.held()?, vec![false, true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(2)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        // With the directory gone, the first destination is repaired as well.
        fs::remove_dir(&blob)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(fx.held()?, vec![true, true, true]);

        Ok(())
    }

    /// A blob that is at a destination without a record of it is not counted as
    /// stored there: a destination that was removed and added again is supplied
    /// anew, from the one that kept its record. What is there and is not the
    /// blob on record is left as it is, until it is moved away.
    #[tokio::test]
    async fn a_blob_without_a_record_is_not_counted() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let dests: Vec<&Path> = fx.dests.iter().map(PathBuf::as_path).collect();
        let first = dests.first().copied().ok_or_else(|| anyhow!("no dest"))?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[first])?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &dests)?;

        // What is at the second destination now could be anything.
        fx.store(1)?
            .put(&id, b"not what the catalog has a key for")
            .await?;
        assert_eq!(fx.held()?, vec![true, false]);
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 0));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        assert_eq!(
            fx.store(1)?.get(&id).await?,
            b"not what the catalog has a key for"
        );
        assert_eq!(fx.held()?, vec![true, false]);

        fx.store(1)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    #[tokio::test]
    async fn verify_detects_missing_blob_without_repairing() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id).await?;

        let report = verify(&fx.cfg, "t", None, None).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        // No repair requested -> still missing.
        assert!(!store.exists(&id).await?);

        Ok(())
    }

    // Other platforms' file systems refuse such a name.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn repair_reseals_from_a_source_whose_name_is_not_utf8() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let fx = setup(1).await?;
        let source = fx
            .src
            .join(OsStr::from_bytes(b"d\xFF"))
            .join(OsStr::from_bytes(b"caf\xE9.txt"));
        fs::create_dir_all(source.parent().ok_or_else(|| anyhow!("no parent"))?)?;
        fs::write(&source, b"only under an invalid name")?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await?;

        let id = blake3_keyed_bytes(b"only under an invalid name", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        assert_eq!(
            decrypt_blob(&catalog, &store, &fx.mnemonic, &id).await?,
            b"only under an invalid name"
        );

        Ok(())
    }

    /// A check only reads: it goes through while another command holds the lock.
    #[tokio::test]
    async fn a_check_does_not_need_the_lock() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let _held = fx.lock()?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.missing, 1);
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    #[tokio::test]
    async fn a_repair_under_another_backups_lock_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let other = CatalogLock::try_acquire(&fx.cfg, "other")?;
        let Err(err) = verify(&fx.cfg, "t", Some(other), Some(fx.keys.clone())).await else {
            return Err(anyhow!("a repair ran under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    /// Content that is on record and that no version has (a run stored it and
    /// was stopped before it recorded its version) is owed to no destination:
    /// nothing is missing where one lacks it, and a repair neither copies it nor
    /// calls it lost for good. Its recorded copy is looked at all the same: once
    /// that is gone, a repair drops the record, and the run that finds the
    /// content again stores it instead of going by a copy that is not there.
    #[tokio::test]
    async fn a_copy_of_content_that_no_version_has_is_checked_and_not_owed() -> Result<()> {
        let fx = setup(2).await?;
        let contents = b"stored by a run that was stopped";
        let unused = blake3_keyed_bytes(contents, &fx.naming_key);
        let catalog = fx.catalog()?;
        let first = catalog
            .destinations()?
            .first()
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no destination"))?;
        let sealed = seal_content(contents, &catalog.public_key()?, &unused.to_hex())?;
        fx.store(0)?.put(&unused, &sealed.blob).await?;
        catalog.record_sealed_copy(
            &unused,
            &SealedKey {
                wrapped: &sealed.wrapped_key,
                eph: &sealed.ephemeral_public_key,
                digest: BlobDigest::of(&sealed.blob),
            },
            first,
        )?;
        let repair = || verify(&fx.cfg, "t", fx.lock().ok(), Some(fx.keys.clone()));

        // In place: looked at, and wanted nowhere else.
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.content_ids, report.missing), (2, 0));
        assert_eq!(report.unused_missing, 0);
        let report = repair().await?;
        assert_eq!((report.missing, report.unused_missing), (0, 0));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert!(!fx.store(1)?.exists(&unused).await?);
        assert_eq!(fx.copies(&unused)?, vec![state("verified", true, true)]);

        // Gone: a check says so and leaves the record, a repair drops it.
        fx.store(0)?.remove(&unused).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(fx.copies(&unused)?, vec![state("verified", true, true)]);
        let report = repair().await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(fx.copies(&unused)?, vec![state("pending", false, false)]);
        assert_eq!(fx.held()?, vec![true, true]);
        // Nothing is left to look at.
        let report = repair().await?;
        assert_eq!((report.content_ids, report.unused_missing), (1, 0));

        // The next run finds a file with that content and stores it.
        fs::write(fx.src.join("back.txt"), contents)?;
        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await?;
        assert_eq!(result.stored_blobs, 1);
        assert_eq!(fx.held()?, vec![true, true]);
        for dest in 0..2 {
            let plain =
                decrypt_blob(&fx.catalog()?, &fx.store(dest)?, &fx.mnemonic, &unused).await?;
            assert_eq!(plain, contents);
        }

        Ok(())
    }

    /// A damaged copy of content that no version has is like one that is
    /// gone: nothing is owed and nothing is copied, a check counts it, and a
    /// repair drops the record, so the run that finds the content again stores
    /// it instead of going by a copy that is not the blob.
    #[tokio::test]
    async fn a_damaged_copy_of_content_that_no_version_has_stops_counting() -> Result<()> {
        let fx = setup(2).await?;
        let contents = b"stored by a run that was stopped";
        let unused = blake3_keyed_bytes(contents, &fx.naming_key);
        let catalog = fx.catalog()?;
        let first = catalog
            .destinations()?
            .first()
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no destination"))?;
        let sealed = seal_content(contents, &catalog.public_key()?, &unused.to_hex())?;
        fx.store(0)?.put(&unused, &sealed.blob).await?;
        catalog.record_sealed_copy(
            &unused,
            &SealedKey {
                wrapped: &sealed.wrapped_key,
                eph: &sealed.ephemeral_public_key,
                digest: BlobDigest::of(&sealed.blob),
            },
            first,
        )?;
        let uploaded = state("uploaded", true, false);

        // Other bytes of the same size: only reading the copy tells.
        flip_a_bit(&fx.store(0)?, &unused).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.unused_missing, report.damaged), (0, 0));
        let report = deep_check(&fx).await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(report.damaged, 1);
        assert_eq!(fx.copies(&unused)?, vec![uploaded]);

        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert_eq!(fx.copies(&unused)?, vec![state("pending", false, false)]);
        assert!(!fx.store(1)?.exists(&unused).await?);
        assert_eq!(fx.held()?, vec![true, true]);

        Ok(())
    }

    /// The copy a repair is about to work from changes after it was looked
    /// at: it goes away, or gets longer. What the read finds counts like what
    /// the look would have found: that copy stops counting, and the repair
    /// works from the next one that is the blob. A copy that went away is
    /// written again; one that got longer is not the blob, and is left as it is.
    #[test]
    fn a_copy_that_changes_after_it_was_looked_at_is_dealt_with() -> Result<()> {
        use std::time::Duration;

        for removed in [false, true] {
            stepping_runtime()?.block_on(async {
                let fx = setup(3).await?;
                let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
                let first = blob_path(&fx, 0, &id)?;
                let good = fs::read(&first)?;
                fx.store(2)?.remove(&id).await?;
                let pending = state("pending", false, false);

                let (cfg, keys, lock) = (fx.cfg.clone(), fx.keys.clone(), fx.lock()?);
                let mut stepper = Stepper::hold().await?;
                let repair =
                    tokio::spawn(async move { verify(&cfg, "t", Some(lock), Some(keys)).await });
                // The first two destinations were looked at by the time the
                // loss at the third is on record, and nothing was read yet.
                while fx.copies(&id)?.get(2) != Some(&pending) {
                    stepper.step().await?;
                    if repair.is_finished() {
                        return Err(anyhow!("the repair was over before it read a copy"));
                    }
                }
                if removed {
                    fs::remove_file(&first)?;
                } else {
                    let mut longer = good.clone();
                    longer.push(7);
                    fs::write(&first, longer)?;
                }
                drop(stepper);

                let report = tokio::time::timeout(Duration::from_secs(30), repair).await???;
                assert!(
                    left_as_it_is(&report, usize::from(!removed)),
                    "removed: {removed}, {:?}",
                    report.troubles
                );
                assert_eq!(
                    (report.missing, report.damaged, report.repaired_by_copy),
                    (2, usize::from(!removed), 1 + usize::from(removed)),
                    "removed: {removed}"
                );
                assert_eq!(fs::read(blob_path(&fx, 2, &id)?)?, good);
                assert_eq!(fs::read(blob_path(&fx, 0, &id)?)? == good, removed);
                assert_eq!(fx.held()?, vec![removed, true, true]);

                anyhow::Ok(())
            })?;
        }

        Ok(())
    }

    /// The lock stays held for as long as the repair works.
    #[test]
    fn a_repair_keeps_the_lock_while_it_works() -> Result<()> {
        use crate::engine::lock::CatalogBusy;
        use std::time::Duration;

        stepping_runtime()?.block_on(async {
            let fx = setup(2).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            fx.store(0)?.remove(&id).await?;
            let missing = blob_path(&fx, 0, &id)?;

            // The repair stands still at its first look at a destination.
            let stepper = Stepper::hold().await?;
            let (cfg, keys, lock) = (fx.cfg.clone(), fx.keys.clone(), fx.lock()?);
            let repair =
                tokio::spawn(async move { verify(&cfg, "t", Some(lock), Some(keys)).await });
            stepper.let_tasks_run().await;

            // It is in the middle of its work: nobody else gets the lock, and
            // nothing is repaired yet.
            assert!(!repair.is_finished());
            assert!(
                fx.lock()
                    .is_err_and(|err| err.downcast_ref::<CatalogBusy>().is_some())
            );
            assert!(!missing.exists());

            // With the thread back, the repair writes the copy and lets go.
            drop(stepper);
            let report = tokio::time::timeout(Duration::from_secs(30), repair).await???;
            assert_eq!(report.repaired_by_copy, 1);
            assert!(missing.is_file());
            fx.lock()?;

            Ok(())
        })
    }

    /// A repair that writes a blob to two destinations has the first copy on
    /// record while it is still writing the second: stopped there, it loses
    /// nothing of what it did.
    #[test]
    fn a_copy_is_on_record_while_the_next_one_is_written() -> Result<()> {
        use std::time::Duration;

        stepping_runtime()?.block_on(async {
            let fx = setup(3).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            fx.store(1)?.remove(&id).await?;
            fx.store(2)?.remove(&id).await?;
            let last = blob_path(&fx, 2, &id)?;
            let (uploaded, pending) = (
                state("uploaded", true, false),
                state("pending", false, false),
            );

            let mut stepper = Stepper::hold().await?;
            let (cfg, keys, lock) = (fx.cfg.clone(), fx.keys.clone(), fx.lock()?);
            let repair =
                tokio::spawn(async move { verify(&cfg, "t", Some(lock), Some(keys)).await });

            // One blocking call of the repair at a time: first both copies are
            // found gone, then the second destination gets its copy.
            let mut both_gone = false;
            loop {
                stepper.step().await?;
                if repair.is_finished() {
                    return Err(anyhow!(
                        "the repair ended before its first copy was on record"
                    ));
                }
                let copies = fx.copies(&id)?;
                if copies.get(1) == Some(&pending) && copies.get(2) == Some(&pending) {
                    both_gone = true;
                } else if both_gone && copies.get(1) == Some(&uploaded) {
                    // On record, and the last destination is yet to get its blob.
                    assert_eq!(copies.get(2), Some(&pending));
                    assert!(!last.exists());
                    break;
                }
            }

            drop(stepper);
            let report = tokio::time::timeout(Duration::from_secs(30), repair).await???;
            assert_eq!((report.repaired_by_copy, report.troubles.len()), (2, 0));
            assert_eq!(fx.held()?, vec![true, true, true]);

            Ok(())
        })
    }

    /// A destination that a repair could not look at gets no new seal from it:
    /// its records were not confirmed. Here an earlier repair that was stopped
    /// left a copy on record there without the seal, and the blob has gone since.
    #[tokio::test]
    async fn a_destination_that_could_not_be_looked_at_gets_no_new_seal() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let second = catalog
            .destinations()?
            .get(1)
            .ok_or_else(|| anyhow!("no destination"))?
            .id;
        // What the stopped repair left: the copy at the second destination on
        // record, the version not sealed there yet.
        catalog.record_copy_states(&[(id, second, CopyState::Lost)])?;
        catalog.record_copy_states(&[(id, second, CopyState::Uploaded)])?;
        assert_eq!(fx.held()?, vec![true, false, true]);
        // Since then that blob went, and its place cannot be looked at; the
        // third destination lost its blob too.
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        let shard = blob_path(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&shard)?;
        let report = repaired?;
        assert_eq!((report.repaired_by_copy, report.troubles.len()), (1, 1));
        // The third destination is repaired and sealed again; the second is not
        // sealed on the strength of a record nobody could check.
        assert_eq!(fx.held()?, vec![true, false, true]);

        // The repair that can look finds the blob gone, stores it, and seals.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.troubles.len()), (1, 0));
        assert_eq!(fx.held()?, vec![true, true, true]);

        Ok(())
    }

    /// A file where a destination's shard directory should be: the blob cannot
    /// be below it, so the copy is gone, not unknown. It is sealed again for the
    /// destination that can take it, and the one that cannot is reported.
    #[tokio::test]
    async fn a_file_in_place_of_a_shard_directory_means_the_blob_is_gone() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let shard = blob_path(&fx, 0, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        fs::remove_dir_all(&shard)?;
        fs::write(&shard, b"not a directory")?;
        fx.store(1)?.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (
                report.missing,
                report.repaired_by_reseal,
                report.troubles.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("uploaded", true, false)
            ]
        );
        assert_eq!(fx.held()?, vec![false, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    #[tokio::test]
    async fn repair_copies_from_healthy_destination() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let broken = fx.store(0)?;
        let healthy = fx.store(1)?;
        broken.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Copied back, and both copies are byte-identical (same key preserved).
        assert!(broken.exists(&id).await?);
        assert_eq!(broken.get(&id).await?, healthy.get(&id).await?);

        // Still decrypts with the original (unchanged) catalog key.
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        let plaintext = decrypt_blob(&catalog, &broken, &fx.mnemonic, &id).await?;
        assert_eq!(plaintext, b"hello world");

        Ok(())
    }

    #[tokio::test]
    async fn repair_reseals_when_gone_everywhere() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        for dest in &fx.dests {
            Blobs::new(dest).remove(&id).await?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Re-sealed into every destination; the new (updated) key decrypts it.
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        for dest in &fx.dests {
            let store = Blobs::new(dest);
            assert!(store.exists(&id).await?);
            let plaintext = decrypt_blob(&catalog, &store, &fx.mnemonic, &id).await?;
            assert_eq!(plaintext, b"hello world");
        }

        Ok(())
    }

    #[tokio::test]
    async fn unrecoverable_when_source_and_all_copies_gone() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reseal_does_not_read_a_source_through_a_symlink() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        // The only source with that content is now a symlink to a file with the
        // same bytes outside the backed-up directory.
        let outside = fx.cfg.join("outside.txt");
        fs::write(&outside, b"hello world")?;
        fs::remove_file(fx.src.join("a.txt"))?;
        std::os::unix::fs::symlink(&outside, fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);

        Ok(())
    }

    /// The same when the link is a directory on the way to the file: the
    /// file that is reached is a regular one, and it is not the scanned one.
    #[cfg(unix)]
    #[tokio::test]
    async fn reseal_does_not_read_a_source_below_a_linked_directory() -> Result<()> {
        let fx = build(&[("sub/a.txt", b"hello world")], 1, false).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let outside = fx.cfg.join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("a.txt"), b"hello world")?;
        fs::remove_dir_all(fx.src.join("sub"))?;
        std::os::unix::fs::symlink(&outside, fx.src.join("sub"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);

        Ok(())
    }

    /// A repair that cannot use its temporary directory repairs nothing. A
    /// check keeps no blob, and needs none.
    #[tokio::test]
    async fn a_repair_needs_its_temporary_directory() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let missing = fx.cfg.join("missing");

        let checked = verify_to(&fx.cfg, "t", None, None, Depth::Size, Some(&missing)).await?;
        assert_eq!(checked.missing, 1);

        let repaired = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Size,
            Some(&missing),
        )
        .await;
        let Err(err) = repaired else {
            return Err(anyhow!("a repair went on without its temporary directory"));
        };
        assert!(
            format!("{err:#}").contains("temporary directory"),
            "{err:#}"
        );
        assert!(!fx.store(0)?.exists(&id).await?);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);

        Ok(())
    }

    #[tokio::test]
    async fn verify_passes_when_all_blobs_present() -> Result<()> {
        let fx = setup(2).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.content_ids, 1);
        assert_eq!(report.destinations, 2);
        Ok(())
    }

    /// Re-sealing must replace the catalog's wrapped key (it cannot reuse the old
    /// one — the host never had the plaintext content key). Guards against a
    /// regression where the blob is rewritten but the key is left stale.
    #[tokio::test]
    async fn reseal_replaces_the_catalog_key() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);

        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        let before = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no key before"))?;

        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);

        let after = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no key after"))?;
        assert_ne!(before, after, "reseal should rewrap with a fresh key");

        // And it still decrypts to the original bytes under the new key.
        let plaintext = decrypt_blob(&catalog, &fx.store(0)?, &fx.mnemonic, &id).await?;
        assert_eq!(plaintext, b"hello world");
        Ok(())
    }

    /// Deduplicated content has several source paths; losing one must not make the
    /// blob unrecoverable as long as a duplicate source survives.
    #[tokio::test]
    async fn reseal_uses_a_surviving_duplicate_source() -> Result<()> {
        let fx = build(&[("dup1.txt", b"same"), ("dup2.txt", b"same")], 1, false).await?;
        let id = blake3_keyed_bytes(b"same", &fx.naming_key);

        // One blob for both files; remove it and delete only the first source.
        fx.store(0)?.remove(&id).await?;
        fs::remove_file(fx.src.join("dup1.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.content_ids, 1);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert!(fx.store(0)?.exists(&id).await?);
        Ok(())
    }

    /// Verify must flag only the blobs that are actually gone, not every blob.
    #[tokio::test]
    async fn verify_reports_only_the_missing_blob() -> Result<()> {
        let fx = build(&[("a.txt", b"alpha"), ("b.txt", b"beta")], 1, false).await?;
        let gone = blake3_keyed_bytes(b"alpha", &fx.naming_key);
        fx.store(0)?.remove(&gone).await?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.content_ids, 2);
        assert_eq!(report.missing, 1);
        Ok(())
    }

    /// An S3 destination that was never enrolled is not looked at, not even
    /// by a check, and is not skipped: it fails the check, and the others
    /// are checked.
    #[tokio::test]
    async fn an_s3_destination_that_was_never_enrolled_fails_the_check() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world")], 1, true).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.destinations, 2);
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("was never enrolled")),
            "{:?}",
            report.troubles
        );
        assert_eq!(report.missing, 0);
        Ok(())
    }

    /// A blob that is too long to be kept in memory is checked, copied from a
    /// destination and sealed again from its source like any other, by way of
    /// the scratch directory, and nothing of it is left there.
    #[tokio::test]
    async fn a_long_blob_is_checked_copied_and_sealed_again() -> Result<()> {
        use crate::storage::spool::SPOOL_MEMORY;
        use rand::Rng;

        // It does not compress, so its blob is longer than what memory keeps.
        let mut content = vec![0_u8; SPOOL_MEMORY + 300_000];
        rand::rng().fill_bytes(&mut content);
        let fx = build(&[("long.bin", &content)], 2, false).await?;
        let id = blake3_keyed_bytes(&content, &fx.naming_key);
        let whole = fx.store(1)?.get(&id).await?;
        assert!(whole.len() > SPOOL_MEMORY);
        let scratch_is_empty = || -> Result<bool> {
            Ok(fs::read_dir(&fx.cfg)?
                .filter_map(std::result::Result::ok)
                .all(|entry| !entry.file_name().to_string_lossy().contains("spool")))
        };

        assert_eq!(deep_check(&fx).await?.missing, 0);

        // One bit, far into the blob: found by reading it, and left as it is.
        // Moved away, the copy is written again from the other destination.
        let mut damaged = whole.clone();
        if let Some(byte) = damaged.get_mut(SPOOL_MEMORY) {
            *byte ^= 1;
        }
        fx.store(0)?.put(&id, &damaged).await?;
        let report = deep_check(&fx).await?;
        assert_eq!((report.missing, report.damaged), (1, 1));
        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert!(left_as_it_is(&report, 1), "{:?}", report.troubles);
        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert_eq!(fx.store(0)?.get(&id).await?, whole);
        assert!(scratch_is_empty()?);

        // Gone everywhere: sealed again from the source, under a new key.
        for dest in 0..2 {
            fx.store(dest)?.remove(&id).await?;
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 1));
        let sealed_again = fx.store(0)?.get(&id).await?;
        assert_ne!(sealed_again, whole);
        assert_eq!(fx.store(1)?.get(&id).await?, sealed_again);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            content
        );
        assert_eq!(deep_check(&fx).await?.missing, 0);
        assert_eq!(fx.held()?, vec![true, true]);
        assert!(scratch_is_empty()?);

        Ok(())
    }

    /// Build a backup with `count` distinct files (`f0.txt`…), one blob each.
    async fn build_many(count: usize, dest_count: usize) -> Result<(Fixture, Vec<ContentId>)> {
        let owned: Vec<(String, Vec<u8>)> = (0..count)
            .map(|i| (format!("f{i}.txt"), format!("content-{i}").into_bytes()))
            .collect();
        let files: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_slice()))
            .collect();
        let fx = build(&files, dest_count, false).await?;
        let ids = owned
            .iter()
            .map(|(_, c)| blake3_keyed_bytes(c, &fx.naming_key))
            .collect();
        Ok((fx, ids))
    }

    /// The concurrent fan-out must count every missing blob exactly once across
    /// many content ids (guards the per-id outcome fold).
    #[tokio::test]
    async fn verify_aggregates_missing_across_many_contents() -> Result<()> {
        let (fx, ids) = build_many(12, 1).await?;
        let store = fx.store(0)?;

        let mut removed = 0;
        for (i, id) in ids.iter().enumerate() {
            if i % 3 == 0 {
                store.remove(id).await?;
                removed += 1;
            }
        }

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.content_ids, 12);
        assert_eq!(report.missing, removed);
        Ok(())
    }

    /// All blobs and all sources gone: every id is unrecoverable, collected from
    /// the out-of-order fan-out and returned sorted (deterministic output).
    #[tokio::test]
    async fn repair_collects_all_unrecoverable_sorted() -> Result<()> {
        let (fx, ids) = build_many(8, 1).await?;
        let store = fx.store(0)?;

        for id in &ids {
            store.remove(id).await?;
        }
        for entry in fs::read_dir(&fx.src)? {
            fs::remove_file(entry?.path())?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 0);

        let mut ids: Vec<String> = ids.iter().map(ContentId::to_hex).collect();
        ids.sort();
        assert_eq!(report.unrecoverable, ids);
        Ok(())
    }
}
