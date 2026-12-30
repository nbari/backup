//! By default, check the size of every recorded pack copy and count the
//! chunks owed to each destination. Read a pack with a reported size mismatch
//! before calling it damaged. A check reads catalog pages without the backup
//! lock.
//!
//! Check the head and each object of every credited catalog publication.
//! With `--deep`, read and hash these objects and every recorded pack copy
//! in full, including pack copies that no version uses. With `--part`, only
//! the selected packs get full reads; all others get the usual size check.
//!
//! With `--repair`, hold the backup lock, reconcile pending writes, record
//! confirmed losses, and supply missing chunks for current and older versions.
//! A pack can be copied or taken onto the record only after a whole read
//! confirms its digest. Repair can also reseal from source and republish the
//! catalog when a destination is owed one.

use crate::{
    db::sqlite::{
        CreditedPublication, Destination, PendingPagedPublication, PublicationCredits,
        SqliteCatalog,
    },
    engine::{
        catalog_pages::head::stored_len,
        destination,
        lock::CatalogLock,
        progress::Progress,
        publish::{
            Evidence, Outlet, Publisher, Troubles, credited_closure, pending_state_evidence,
            publish, resume, withdraw_publication_credit,
        },
        run::{NamingKey, scan_worker_count},
        scratch as work_scratch,
        wkey::Keys,
        write::{Place, Recorder, reconcile_writes},
    },
    storage::{
        BlobCopy, BlobStore, DestinationKind, Generation, Namespace, ObjectKey, Store,
        check_object,
        spool::{Scratch, Spool},
    },
    utils::{hash::BlobDigest, tag::CatalogKey},
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashMap, HashSet},
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

mod heads;
mod packs;
mod part;
mod protection;

pub use heads::{HeadReport, HeadState};
pub use part::VerifyPart;
pub use protection::{Found, MarkerRead, Protected, ProtectionReport, protection};

#[cfg(not(test))]
const CONTENTS_PAGE: usize = 4096;
#[cfg(test)]
const CONTENTS_PAGE: usize = 2;

pub struct VerifyReport {
    pub destinations: usize,
    pub pack_copies: PackCopiesChecked,
    /// Owed (chunk, destination) pairs without a counted copy.
    pub missing: usize,
    /// Recorded pack copies with a different length or different bytes.
    pub damaged: usize,
    /// The recorded pack copies found gone or damaged, each as
    /// `destination: object (gone|damaged)` with the object named as its
    /// store names it.
    pub lost_copies: Sample,
    /// Copies made from packs found in place without a copy record.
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
    /// The destinations (of a check) where this catalog, recovered, has no
    /// publication credit yet, while the newest head there is one it knows
    /// (the one it was recovered from, or one of its own), in words. The
    /// credit is what this catalog has on record; the catalog that head names
    /// there (its manifest and pieces) was not checked.
    pub unpublished_since_recovery: Vec<String>,
    /// The destinations (of a check) where no catalog on record seals the
    /// latest version and whose newest head could not be looked at (not
    /// mounted, or not reachable) or was not checked, in words: why is among
    /// the troubles, or told with the heads.
    pub unreached_catalogs: Vec<String>,
    /// The destinations (of a check) where no catalog on record seals the
    /// latest version and whose newest head is not one this catalog knows
    /// (rolled back, replaced, newer, not a head), or whose marker is not the
    /// one on record, in words: a repair refuses them until that is settled,
    /// so publishing there is not what to do first.
    pub unsettled_catalogs: Vec<String>,
    /// Destinations awaiting publication of the retention barrier.
    pub retention_pending: Vec<String>,
    /// The destinations where a repair found the published catalog gone or
    /// damaged and published it again, in words.
    pub republished: Vec<String>,
    /// Local publication evidence that needs to be rebuilt.
    pub republish_requested: Vec<String>,
    /// What could not be looked at, read or written at a destination, in words.
    /// The copies concerned are on record as they were; everything else was
    /// checked (and repaired) all the same. A command that has any has failed.
    pub troubles: Sample,
    /// Full reads whose dates could not be queued for the next writer.
    pub unqueued_pack_reads: usize,
    /// Scratch directories left in place and any trouble listing them.
    pub scratch_warnings: Vec<String>,
    /// Temporary probes left by repair at locked destinations.
    pub probe_warnings: Vec<String>,
    /// The newest head at each destination against what the catalog knows of
    /// it (a check), or the generation on record once a repair is done.
    pub heads: Vec<HeadReport>,
    pub(crate) started: bool,
    pub(crate) sites: Vec<DestinationCheck>,
    pub(crate) unreadable_sources: Option<Sample<PathBuf>>,
    pub(crate) stop_reason: &'static str,
    pub(crate) check_reasons: Vec<&'static str>,
    pub(crate) latest_version: Option<i64>,
}

pub(crate) struct DestinationCheck {
    pub id: i64,
    ident: Option<[u8; 16]>,
    pub label: String,
    pub kind: DestinationKind,
    pub unavailable: bool,
    pub reason: Option<&'static str>,
    pub refused: bool,
    pub packs: Option<PackCopiesChecked>,
    pub pack_issues: ObjectIssues,
    pub repaired: Option<usize>,
    pub owed_chunks: Option<usize>,
    pub catalog: CatalogCheck,
    pub latest_sealed_version: Option<i64>,
}

pub(crate) const DISK_ABSENT: &str = "Disk destination is absent";

#[derive(Default)]
pub(crate) struct ObjectIssues {
    pub missing: Sample<PathBuf>,
    pub damaged: Sample<PathBuf>,
    pub unreadable: Sample<PathBuf>,
}

impl ObjectIssues {
    pub(super) fn merge(&mut self, other: Self) {
        self.missing.merge(other.missing);
        self.damaged.merge(other.damaged);
        self.unreadable.merge(other.unreadable);
    }
}

#[derive(Default)]
pub(crate) struct CatalogCheck {
    pub checked: Option<usize>,
    credited_generation: Option<u64>,
    pub issues: ObjectIssues,
    pub marker_checked: bool,
    pub republished: Option<bool>,
    pub reason: Option<&'static str>,
    pub gap: Option<&'static str>,
}

/// Copy counts for a pack catalog.
#[derive(Clone, Copy, Default)]
pub struct PackCopiesChecked {
    pub checked: usize,
    pub missing: usize,
    /// Complete reads of recorded copies during the initial pack check.
    pub read: CopyTotals,
    /// Recorded copies that matched by size alone during that check.
    pub size_only: CopyTotals,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyTotals {
    pub copies: usize,
    pub bytes: u128,
}

impl CopyTotals {
    fn count(&mut self, bytes: u64) {
        self.copies += 1;
        self.bytes += u128::from(bytes);
    }

    fn merge(&mut self, other: Self) {
        self.copies += other.copies;
        self.bytes += other.bytes;
    }
}

/// What a report keeps of a list that can be as long as the backup (a
/// destination that cannot be read gives a trouble for every blob): how many
/// there are, and the first [`Sample::KEPT`] of them in order, so that what
/// is held does not grow with the backup and what is told does not depend on
/// the order the checks completed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample<T = String> {
    total: usize,
    kept: Vec<T>,
}

impl<T> Default for Sample<T> {
    fn default() -> Self {
        Self {
            total: 0,
            kept: Vec::new(),
        }
    }
}

impl<T: Ord> Sample<T> {
    /// How many are kept.
    pub const KEPT: usize = 100;

    /// Count `item`, and keep it if it is among the first.
    pub fn push(&mut self, item: T) {
        self.total += 1;
        let at = self.kept.partition_point(|kept| *kept <= item);
        if at < Self::KEPT {
            self.kept.insert(at, item);
            self.kept.truncate(Self::KEPT);
        }
    }

    pub(crate) fn merge(&mut self, sample: Self) {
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
    pub fn as_slice(&self) -> &[T] {
        &self.kept
    }

    /// How many there are beyond the ones kept.
    #[must_use]
    pub fn more(&self) -> usize {
        self.total.saturating_sub(self.kept.len())
    }

    /// The ones kept, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.kept.iter()
    }
}

impl<T: Ord> Extend<T> for Sample<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, items: I) {
        for item in items {
            self.push(item);
        }
    }
}

impl<T: Ord> From<Vec<T>> for Sample<T> {
    fn from(items: Vec<T>) -> Self {
        items.into_iter().collect()
    }
}

impl<T: Ord> FromIterator<T> for Sample<T> {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        let mut sample = Self::default();
        sample.extend(items);
        sample
    }
}

impl<'a, T> IntoIterator for &'a Sample<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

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
    pub(crate) fn of(destinations: usize) -> Self {
        Self {
            destinations,
            pack_copies: PackCopiesChecked::default(),
            missing: 0,
            damaged: 0,
            lost_copies: Sample::default(),
            from_unrecorded: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Sample::default(),
            lost_catalogs: Vec::new(),
            unpublished_since_recovery: Vec::new(),
            unreached_catalogs: Vec::new(),
            unsettled_catalogs: Vec::new(),
            retention_pending: Vec::new(),
            republished: Vec::new(),
            republish_requested: Vec::new(),
            troubles: Sample::default(),
            unqueued_pack_reads: 0,
            scratch_warnings: Vec::new(),
            probe_warnings: Vec::new(),
            heads: Vec::new(),
            started: false,
            sites: Vec::new(),
            unreadable_sources: None,
            stop_reason: "Verification could not finish checking the backup",
            check_reasons: Vec::new(),
            latest_version: None,
        }
    }

    fn begin(&mut self, configured: &[Destination], details: bool) {
        self.started = true;
        if details {
            self.sites = configured
                .iter()
                .map(|dest| DestinationCheck {
                    id: dest.id,
                    ident: dest.ident,
                    label: dest.label(),
                    kind: dest.kind,
                    unavailable: false,
                    reason: None,
                    refused: false,
                    packs: None,
                    repaired: None,
                    pack_issues: ObjectIssues::default(),
                    owed_chunks: None,
                    catalog: CatalogCheck::default(),
                    latest_sealed_version: None,
                })
                .collect();
        }
    }

    fn catalog_checks(&mut self, checks: HashMap<i64, CatalogCheck>) {
        for (id, catalog) in checks {
            if let Some(site) = self.site(id) {
                site.catalog.checked = catalog.checked;
                site.catalog.credited_generation = catalog.credited_generation;
                site.catalog.reason = catalog.reason;
                site.catalog.issues.merge(catalog.issues);
            }
        }
    }

    fn site(&mut self, id: i64) -> Option<&mut DestinationCheck> {
        self.sites.iter_mut().find(|site| site.id == id)
    }
}

/// Verify a backup's destinations, repairing missing chunks when `repair` brings
/// the backup's lock.
///
/// `keys` are needed only by a repair: the naming key re-seals from source (it
/// verifies the source still matches the content id), the catalog key
/// authenticates the destinations; pass `None` for a check.
///
/// A repair writes, so it is given the lock it works under. Each step that puts
/// a pack in place holds a share of it until the pack is there, so the lock is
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
    /// Read only the pack copies in this part in full, plus the published
    /// catalog at every destination. A part is always read-only.
    Part(VerifyPart),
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
    verify_reporting(
        config_dir,
        name,
        repair,
        keys,
        depth,
        temp_dir,
        Reporting::default(),
    )
    .await
}

#[derive(Default)]
pub(crate) struct Reporting<'a> {
    pub outage_warning: Option<crate::storage::s3::OutageWarning>,
    pub progress: Option<&'a Progress>,
    pub report: Option<&'a mut VerifyReport>,
}

pub(crate) async fn verify_reporting(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
    keys: Option<Keys>,
    depth: Depth,
    temp_dir: Option<&Path>,
    reporting: Reporting<'_>,
) -> Result<VerifyReport> {
    let depth = match depth {
        Depth::Part(_) if repair.is_some() => anyhow::bail!("--part cannot be used with --repair"),
        Depth::Part(part) if part.is_whole() => Depth::Bytes,
        depth => depth,
    };
    // Absolute, as the lock is: a repair works on the backup the lock was taken
    // for, wherever the working directory goes meanwhile.
    let config_dir = std::path::absolute(config_dir)?;
    let (catalog, lock) = open_catalog(&config_dir, name, repair)
        .map_err(|err| crate::db::space::configuration(err, &config_dir))?;
    check_catalog(&catalog).await?;
    let mut plain = VerifyReport::of(0);
    let details = reporting.report.is_some();
    let report = reporting.report.unwrap_or(&mut plain);
    let pack_checks = packs::Checks {
        depth,
        progress: reporting.progress.filter(|_| depth != Depth::Size),
        details,
    };
    let result = verify_catalog(
        (&config_dir, name),
        (&catalog, lock.clone()),
        keys,
        pack_checks,
        temp_dir,
        reporting.outage_warning,
        report,
    )
    .await;
    if details && report.started {
        match catalog.latest_seals(report.sites.iter().map(|site| (site.id, site.ident))) {
            Ok((latest, seals)) => {
                // A read-only check may have seen an older latest version.
                // Keep the seal records but only assess the version we checked.
                report.latest_version =
                    latest.filter(|_| lock.is_some() || report.latest_version == latest);
                for (site, seal) in report.sites.iter_mut().zip(seals) {
                    site.latest_sealed_version = seal;
                }
            }
            Err(err) if result.is_ok() => {
                report.stop_reason = "Recorded version seals could not be read";
                return Err(err);
            }
            Err(_) => {}
        }
    }
    result?;
    Ok(std::mem::replace(report, VerifyReport::of(0)))
}

async fn verify_catalog(
    (config_dir, name): (&Path, &str),
    (catalog, lock): (&SqliteCatalog, Option<Arc<CatalogLock>>),
    keys: Option<Keys>,
    pack_checks: packs::Checks<'_>,
    temp_dir: Option<&Path>,
    outage_warning: Option<crate::storage::s3::OutageWarning>,
    report: &mut VerifyReport,
) -> Result<()> {
    let repair = lock.is_some();
    // Told before anything is recorded: a temporary directory that a repair
    // cannot use.
    let (scratch, _private) = scratch_for(repair, temp_dir, catalog.db_path())?;
    // Read once: the destinations a check looks at are those it compares
    // with the destinations at its end.
    let configured = catalog.destinations()?;
    let local = ((config_dir, name), &scratch);
    report.begin(&configured, pack_checks.details);
    let (stores, refused) = stores_for(
        catalog,
        &configured,
        lock.as_ref(),
        keys.as_ref(),
        outage_warning,
        report,
    )
    .await?;
    let recorder = lock
        .as_ref()
        .map(|lock| Recorder::new(catalog.clone(), lock.clone()));
    // Check credited publications at marker-identified destinations even
    // after write admission refuses them. Confirmed loss takes away credit.
    let (refused, identified) = Refusal::split(refused);
    // A repair looks at them first, so that it publishes again where one is
    // lost; nothing else writes meanwhile. A check looks at them last, with
    // the catalog as it is then (see the module doc).
    let publications = if let Some(recorder) = &recorder {
        check_published(
            &catalog.publication_credits()?,
            Some(recorder),
            stores.iter().chain(&identified),
            pack_checks,
            local,
        )
        .await?
    } else {
        Published::default()
    };

    let public_key = catalog.public_key()?;
    // What a run or a repair that was stopped left of its writes is told
    // first: a pack that it put in place whole counts (and keeps its key).
    // So are the publications that were left pending.
    let publisher = recorder
        .as_ref()
        .zip(keys.as_ref())
        .map(|(recorder, keys)| Publisher {
            recorder,
            config_dir,
            name,
            key: &keys.catalog_key,
            public_key,
            scratch: &scratch,
        });
    report.destinations = stores.len() + refused.len();
    heads::check(repair, catalog, &stores, (config_dir, name), report).await?;
    let outlets = outlets(&stores, &publications.blocked);
    let (reconciled, resumed) = match &publisher {
        Some(publisher) => ready_stores(publisher, &stores, &outlets, report).await?,
        None => (Vec::new(), Vec::new()),
    };

    report.troubles.extend(refused);
    let mut unresolved = unreconciled(reconciled, report);
    report.troubles.merge(publications.troubles);
    report.catalog_checks(publications.checks);
    report.republish_requested = publications.republish_requested;
    let repairing = keys
        .as_ref()
        .zip(recorder.as_ref())
        .map(|(keys, recorder)| Repair {
            catalog,
            recorder,
            naming_key: &keys.naming_key,
            scratch: &scratch,
        });
    if let Some(repairing) = repairing {
        let skipped_log = config_dir.join(format!("{name}-repair-skipped_files.log"));
        Box::pin(packs::repair(
            repairing,
            pack_checks,
            &stores,
            &identified,
            report,
            &mut unresolved,
            &skipped_log,
        ))
        .await?;
    } else {
        check_destinations(
            catalog,
            &configured,
            &stores,
            &identified,
            pack_checks,
            report,
            local,
        )
        .await?;
    }

    if let Some(lock) = lock {
        hold_checked(lock, catalog.clone(), &stores, &unresolved).await?;
    }
    if let Some(publisher) = &publisher {
        pack_checks
            .publish(publisher, &outlets, resumed, publications.lost, report)
            .await?;
        report.heads = heads::admitted(catalog, &configured, &stores)?;
    }

    Ok(())
}

async fn check_destinations(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    stores: &[Dest],
    identified: &[Dest],
    checks: packs::Checks<'_>,
    report: &mut VerifyReport,
    local: ((&Path, &str), &Scratch),
) -> Result<()> {
    let began = Began::of(catalog, configured)?;
    report.latest_version = began.latest;
    packs::check(catalog, checks, stores, report).await?;
    // Compare publication credit and the catalog's latest version after the pack checks.
    published_last(
        catalog,
        (stores, stores.iter().chain(identified)),
        checks,
        &began,
        report,
        local,
    )
    .await
}

fn unreconciled(reconciled: Troubles, report: &mut VerifyReport) -> HashSet<i64> {
    reconciled
        .into_iter()
        .map(|(id, trouble)| {
            if let Some(site) = report.site(id) {
                site.reason
                    .get_or_insert("Earlier pack writes could not be confirmed");
            }
            report.troubles.push(trouble);
            id
        })
        .collect()
}

async fn check_catalog(catalog: &SqliteCatalog) -> Result<()> {
    let catalog = catalog.clone();
    tokio::task::spawn_blocking(move || catalog.check()).await?
}

/// Where a repair keeps the packs it passes on while they are too long for
/// memory: `temp_dir`, which is told before anything is repaired when it
/// cannot be used. A check only uses scratch when local evidence spills.
fn scratch_for(
    repair: bool,
    temp_dir: Option<&Path>,
    db: &Path,
) -> Result<(Scratch, Option<work_scratch::Temporary>)> {
    let config = db
        .parent()
        .ok_or_else(|| anyhow!("Catalog has no directory"))?;
    if repair {
        let temp = std::path::absolute(temp_dir.unwrap_or(config))?;
        let scratch =
            Scratch::ready(&temp).map_err(|err| crate::db::space::temporary(err.into(), &temp))?;
        return Ok((scratch, None));
    }
    let base = super::ownership::reader_base(db, temp_dir)?;
    if base.external.is_none() {
        return Ok((Scratch::new(base.path), None));
    }
    let (directory, scratch) = base.scratch()?;
    Ok((scratch, Some(work_scratch::Temporary(directory))))
}

/// Record, once every check of a repair is done, the versions that a
/// destination now holds in full (also the ones an earlier repair completed
/// and did not get to record), but only at the destinations in `checked`,
/// where this repair got an answer for every pack: a destination where a copy
/// could not be looked at, read or written holds no more versions on the
/// strength of records that were not confirmed, and after a check that failed
/// nothing was confirmed for the packs that were not checked.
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
        catalog.hold_complete_versions(&checked).map_err(|err| {
            let db = catalog.db_path();
            crate::db::space::configuration(err, db.parent().unwrap_or(db))
        })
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
/// alone writes there. A repair checks a refused destination's publication
/// when its marker was authenticated. A check admits none.
async fn stores_for(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    lock: Option<&Arc<CatalogLock>>,
    keys: Option<&Keys>,
    outage_warning: Option<crate::storage::s3::OutageWarning>,
    report: &mut VerifyReport,
) -> Result<(Vec<Dest>, Vec<Refusal>)> {
    let (stores, unopened) = usable_stores(catalog, configured, lock)?;
    for refusal in &unopened {
        if let Some(site) = report.site(refusal.id) {
            site.note_refusal(refusal);
        }
    }
    if stores.is_empty() {
        let why: Vec<String> = unopened.into_iter().map(|refusal| refusal.why).collect();
        report.troubles.extend(why.iter().cloned());
        report.stop_reason = if why.is_empty() {
            "No destination is configured at a place"
        } else {
            "No destination could be opened"
        };
        return Err(if why.is_empty() {
            anyhow!("no destination of the backup is at a place")
        } else {
            anyhow!(
                "no destination of the backup can be looked at: {}",
                why.join("; ")
            )
        });
    }
    if lock.is_some() {
        let keys = keys.ok_or_else(|| anyhow!("A repair needs the keys of the backup"))?;
        let (admitted, mut refused) = admit_stores(catalog, stores, &keys.catalog_key).await?;
        for dest in &admitted {
            dest.store.admitted_for_writes(outage_warning);
        }
        for refusal in &refused {
            if let Some(site) = report.site(refusal.id) {
                site.note_refusal(refusal);
            }
        }
        refused.extend(unopened);
        Ok((admitted, refused))
    } else {
        Ok((stores, unopened))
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

impl DestinationCheck {
    fn note_refusal(&mut self, refusal: &Refusal) {
        self.refused = true;
        self.unavailable = refusal.unavailable;
        self.reason = Some(refusal.reason);
    }
}

impl Refusal {
    /// Why each was refused, and the stores whose markers were authenticated.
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
    checks: HashMap<i64, CatalogCheck>,
    /// The destinations whose published catalog or head is gone or damaged.
    lost: Vec<Lost>,
    /// What could not be looked at.
    troubles: Sample,
    /// Destinations whose publication evidence cannot support further publication.
    blocked: HashSet<i64>,
    /// Where local evidence is missing and repair requested a fresh publication.
    republish_requested: Vec<String>,
}

/// Check the head and closure of each credit, including at marker-identified
/// destinations refused for writing.
async fn check_published<'a>(
    credits: &PublicationCredits,
    recorder: Option<&Recorder>,
    stores: impl Iterator<Item = &'a Dest>,
    checks: packs::Checks<'_>,
    local: ((&Path, &str), &Scratch),
) -> Result<Published> {
    let mut found = Published::default();
    for &(id, generation) in &credits.inconsistent {
        found.troubles.push(format!(
            "destination {id}: inconsistent publication evidence for credited generation \
             {generation} (check inconclusive)"
        ));
        found.blocked.insert(id);
        if checks.details {
            found.checks.entry(id).or_default().reason =
                Some("Local publication evidence is inconsistent");
        }
    }
    for dest in stores {
        if let Some(credit) = credits
            .valid
            .iter()
            .find(|credit| credit.dest_id == dest.id)
        {
            check_credited(local, recorder, dest, *credit, checks, &mut found).await?;
        }
    }
    Ok(found)
}

async fn check_credited(
    local: ((&Path, &str), &Scratch),
    recorder: Option<&Recorder>,
    dest: &Dest,
    credit: CreditedPublication,
    checks: packs::Checks<'_>,
    found: &mut Published,
) -> Result<()> {
    let generation = Generation::new(credit.generation)?;
    let before = found.troubles.len();
    let mut checked = ClosureCheck {
        dest,
        depth: checks.depth,
        detail: checks.details.then(|| {
            let detail = found.checks.entry(dest.id).or_default();
            detail.checked = Some(0);
            detail.credited_generation = Some(credit.generation);
            detail
        }),
        generation,
        lost: None,
        troubles: &mut found.troubles,
    };
    let mut lost_pieces = recorder.map(|_| local.1.bounded_spool(4096));
    checked
        .object(
            "manifest",
            &ObjectKey::CatalogManifest(credit.manifest),
            credit.manifest,
        )
        .await;
    // A head is told by its bytes, which are one small read; its length is
    // the one the store gives it, and the read compares the bytes.
    let head = ObjectKey::Head(generation);
    let len = stored_len(&dest.store, &head).await;
    checked
        .object_at(
            "head",
            &head,
            BlobDigest {
                len,
                hash: credit.head,
            },
            Depth::Bytes,
        )
        .await;
    let missing_evidence = match credited_closure(local.0, local.1, credit).await {
        Evidence::Valid(closure) => {
            checked.pieces(&closure, &mut lost_pieces).await;
            false
        }
        Evidence::Lost => {
            if let Some(detail) = &mut checked.detail {
                detail.reason = Some("Local publication state is missing or invalid");
            }
            true
        }
        Evidence::Unread(err) => {
            if let Some(detail) = &mut checked.detail {
                detail.reason = Some("Local publication state could not be read");
            }
            checked.troubles.push(format!(
                "{}: cannot read the local publication state for generation {generation}: {err:#}",
                dest.display_name()
            ));
            false
        }
    };
    #[cfg(test)]
    if recorder.is_none() {
        crate::engine::publish::paged_testing::hit(
            crate::engine::publish::paged_testing::Event::CheckedCredit(dest.id, credit.generation),
        )?;
    }
    let has_loss = checked.lost.is_some();
    if let Some(lost) = checked.lost {
        if let Some(recorder) = recorder {
            let lost_pieces = lost_pieces.map(Spool::finish);
            withdraw_publication_credit(local, recorder, credit, lost_pieces.as_ref()).await?;
            #[cfg(test)]
            crate::engine::publish::paged_testing::hit(
                crate::engine::publish::paged_testing::Event::WithdrewCredit(dest.id),
            )?;
        }
        found.lost.push(Lost {
            dest_id: dest.id,
            generation: credit.generation,
            what: lost,
        });
    } else if checked.troubles.len() != before {
        found.blocked.insert(dest.id);
    }
    if missing_evidence && (!has_loss || recorder.is_none()) {
        request_fresh(recorder, dest, credit, found).await?;
    }
    Ok(())
}

pub(super) async fn checked_retention_credit(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    credit: Option<&CreditedPublication>,
) -> Result<bool> {
    let Some(&credit) = credit else {
        return Ok(false);
    };
    let dest = Dest {
        id: outlet.dest_id,
        name: outlet.name.to_owned(),
        store: outlet.store.clone(),
        ident: Some(outlet.ident),
        seen: outlet.seen,
        admitted_tip: None,
    };
    // The caller already authenticated the tip and matched its digest to
    // this credit. Check the rest of the closure once, by digest.
    let local = (publisher.config_dir, publisher.name);
    let Evidence::Valid(closure) = credited_closure(local, publisher.scratch, credit).await else {
        return Ok(false);
    };
    let mut troubles = Sample::default();
    let mut check = ClosureCheck {
        dest: &dest,
        depth: Depth::Bytes,
        detail: None,
        generation: Generation::new(credit.generation)?,
        lost: None,
        troubles: &mut troubles,
    };
    check
        .object(
            "manifest",
            &ObjectKey::CatalogManifest(credit.manifest),
            credit.manifest,
        )
        .await;
    check.pieces(&closure, &mut None).await;
    Ok(check.lost.is_none() && troubles.is_empty())
}

struct ClosureCheck<'a> {
    dest: &'a Dest,
    depth: Depth,
    generation: Generation,
    lost: Option<String>,
    detail: Option<&'a mut CatalogCheck>,
    troubles: &'a mut Sample,
}

impl ClosureCheck<'_> {
    async fn object(
        &mut self,
        what: impl std::fmt::Display + Send,
        key: &ObjectKey,
        digest: BlobDigest,
    ) -> bool {
        self.object_at(what, key, digest, self.depth).await
    }

    /// [`Self::object`], looked at as far as `depth` says.
    async fn object_at(
        &mut self,
        what: impl std::fmt::Display + Send,
        key: &ObjectKey,
        digest: BlobDigest,
        depth: Depth,
    ) -> bool {
        let found = look_at(&self.dest.store, key, digest, depth).await;
        if let Some(detail) = &mut self.detail {
            if !matches!(found, BlobCopy::Unread(_)) {
                *detail.checked.get_or_insert(0) += 1;
            }
            let issues = match found {
                BlobCopy::Blob(()) => None,
                BlobCopy::Gone => Some(&mut detail.issues.missing),
                BlobCopy::Damaged => Some(&mut detail.issues.damaged),
                BlobCopy::Unread(_) => Some(&mut detail.issues.unreadable),
            };
            if let Some(issues) = issues {
                issues.push(self.dest.store.report_path(key));
            }
        }
        let status = match found {
            BlobCopy::Blob(()) => return false,
            BlobCopy::Gone => "gone",
            BlobCopy::Damaged => "damaged",
            BlobCopy::Unread(err) => {
                self.troubles.push(format!(
                    "{}: cannot look at the published {what} {}: {err:#}",
                    self.dest.display_name(),
                    self.generation
                ));
                return false;
            }
        };
        self.lost.get_or_insert_with(|| {
            format!(
                "{}: {what} {} is {status}",
                self.dest.display_name(),
                self.generation
            )
        });
        true
    }

    async fn pieces(
        &mut self,
        closure: &crate::engine::catalog_pages::state::Closure,
        lost: &mut Option<Spool>,
    ) {
        for piece in closure.pieces() {
            let piece = match piece {
                Ok(piece) => piece.sealed,
                Err(err) => {
                    if let Some(detail) = &mut self.detail {
                        detail.reason = Some("Local publication piece list could not be read");
                    }
                    self.troubles.push(format!(
                        "{}: cannot read the piece list for generation {}: {err:#}",
                        self.dest.display_name(),
                        self.generation
                    ));
                    *lost = None;
                    return;
                }
            };
            let key = ObjectKey::CatalogPiece(piece);
            if self.object(&key, &key, piece).await
                && let Some(spool) = lost
                && let Err(err) = spool.write_all(&piece.hash)
            {
                self.troubles.push(format!(
                    "{}: cannot keep the lost pieces for generation {}: {err:#}",
                    self.dest.display_name(),
                    self.generation
                ));
                *lost = None;
            }
        }
    }
}

async fn request_fresh(
    recorder: Option<&Recorder>,
    dest: &Dest,
    credit: CreditedPublication,
    found: &mut Published,
) -> Result<()> {
    let generation = credit.generation;
    let missing = format!(
        "{}: local publication state for generation {generation} is missing or invalid",
        dest.display_name()
    );
    if let Some(recorder) = recorder {
        recorder
            .call(move |catalog| catalog.require_fresh_publication(credit.dest_id))
            .await?;
        found
            .republish_requested
            .push(format!("{missing} (republish requested)"));
    } else {
        found
            .troubles
            .push(format!("{missing} (check inconclusive)"));
    }
    Ok(())
}

async fn check_pending_evidence(
    local: ((&Path, &str), &Scratch),
    pending: &[PendingPagedPublication],
    began: &Began,
    found: &mut Published,
    details: bool,
) {
    for publication in pending {
        let id = publication.publication.dest_id;
        let label = began.destinations.iter().find(|(dest, _, _)| *dest == id);
        let generation = publication.generation;
        let detail = match pending_state_evidence(local.0, local.1, *publication).await {
            Evidence::Valid(()) => continue,
            Evidence::Lost => "missing or invalid".to_string(),
            Evidence::Unread(err) => format!("unreadable: {err:#}"),
        };
        if details {
            found.checks.entry(id).or_default().reason =
                Some("Local state for a pending publication is missing or unreadable");
        }
        let name = label.map_or_else(
            || format!("destination {id}"),
            |(_, name, _)| crate::utils::format::escaped_text(name),
        );
        found.troubles.push(format!(
            "{name}: local publication state for pending generation {generation} is {detail} \
             (check inconclusive)"
        ));
    }
}

/// How many times a check looks at publications when credit or pending
/// evidence changes while it looks.
const PUBLISHED_TRIES: usize = 3;

/// What a check tells at its end, into `report`: the published catalogs of
/// the destinations `(admitted, looked_at)` that are lost, and the admitted
/// ones where the latest version cannot be recovered from there alone.
///
/// A check takes no lock, so a run can publish while it looks: what it finds
/// counts only when the credits and pending attempts it looked at are still
/// current once it has applied the seal rule. It looks again if the evidence
/// changes, and reports an inconclusive check if the evidence keeps changing.
/// And what the check found of the contents is of the catalog as it `began`:
/// a version that a run completed after that may have content the check did
/// not get to, a copy that a repair recorded lost meanwhile may be one the
/// check found in place, and a destination added or replaced meanwhile was
/// not looked at. Nothing it says stands for those, and it says so.
async fn published_last<'a>(
    catalog: &SqliteCatalog,
    (admitted, looked_at): (&[Dest], impl Iterator<Item = &'a Dest> + Clone),
    checks: packs::Checks<'_>,
    began: &Began,
    report: &mut VerifyReport,
    local: ((&Path, &str), &Scratch),
) -> Result<()> {
    // What the newest head at each destination is decides how a destination
    // behind on record is told (see [`behind_at`]).
    let heads = report.heads.clone();
    let mut settled = false;
    for _ in 0..PUBLISHED_TRIES {
        let evidence = catalog.publication_evidence()?;
        let mut found =
            check_published(&evidence.0, None, looked_at.clone(), checks, local).await?;
        check_pending_evidence(local, &evidence.1, began, &mut found, checks.details).await;
        let gaps = unpublished(catalog, admitted, &evidence.0, found.lost, &heads)?;
        if catalog.publication_evidence()? == evidence {
            report.troubles.merge(found.troubles);
            report.catalog_checks(found.checks);
            for (id, gap) in gaps.by_destination {
                if let Some(site) = report.site(id) {
                    site.catalog.gap = Some(gap);
                }
            }
            report.lost_catalogs = gaps.lacking;
            report.unpublished_since_recovery = gaps.since_recovery;
            report.unreached_catalogs = gaps.unreached;
            report.unsettled_catalogs = gaps.unsettled;
            report.retention_pending = gaps.pending;
            settled = true;
            break;
        }
    }
    if !settled {
        report
            .check_reasons
            .push("Catalog publications changed during the check");
        report.troubles.push(
            "catalog publications changed while they were looked at: \
             check again once no run is publishing"
                .to_string(),
        );
    }
    let now = Began::of(catalog, &catalog.destinations()?)?;
    if let Some(latest) = now.latest
        && began.latest != Some(latest)
    {
        report
            .check_reasons
            .push("A new version was recorded during the check");
        report.troubles.push(format!(
            "version {latest} was completed while the check went through the contents: check \
             again once no run is going on"
        ));
    }
    if now.destinations != began.destinations {
        report
            .check_reasons
            .push("Destinations changed during the check");
        report
            .troubles
            .push("the destinations were changed while the check went on: check again".to_string());
    }
    if now.losses != began.losses {
        report
            .check_reasons
            .push("A copy was recorded lost during the check");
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

/// What a check found lacking of the published catalogs, in words.
struct Gaps {
    by_destination: Vec<(i64, &'static str)>,
    /// The catalogs and heads that are lost, and the destinations where no
    /// catalog published there seals the latest version.
    lacking: Vec<String>,
    /// The destinations behind only because this catalog, recovered, has
    /// not published there since.
    since_recovery: Vec<String>,
    /// The destinations behind on record whose newest head could not be
    /// looked at or was not checked.
    unreached: Vec<String>,
    /// The destinations behind on record whose newest head or marker is not
    /// what this catalog knows of them.
    unsettled: Vec<String>,
    /// The destinations awaiting the publication of a retention.
    pending: Vec<String>,
}

/// How a destination behind on record is told, by what its newest head is.
enum Behind {
    Lacking(String),
    SinceRecovery(String),
    Unreached(String),
    Unsettled(String),
}

/// How the destination `dest`, behind on record (no catalog on record there
/// seals the latest version) and with nothing found lost there, is told,
/// by what a check found of its newest head in `heads`. That head decides
/// first: one that is not what this catalog knows of the destination (or a
/// marker that is not the one on record) is unsettled, one that could not
/// be looked at or was not checked is unreached, and no head at all is told
/// as such. Only where the newest head is one this catalog knows is the
/// destination told as not published since a recovery, and then only as
/// far as the catalog knows: it has no publication credit there, and the
/// catalog that head names there was not checked.
fn behind_at(catalog: &SqliteCatalog, dest: &Dest, heads: &[HeadReport]) -> Result<Behind> {
    let state = heads
        .iter()
        .find(|head| head.name == dest.name)
        .map(|head| &head.state);
    let name = dest.display_name();
    let lacking = || {
        Behind::Lacking(format!(
            "{name}: no catalog published there has the latest version, with the keys as they \
             are now"
        ))
    };
    Ok(match state {
        Some(HeadState::Current { generation, .. }) => {
            match catalog.unpublished_since_recovery(dest.id)? {
                Some(recovered) => Behind::SinceRecovery(format!(
                    "{name}: this catalog was recovered from generation {recovered} and has no \
                     publication credit there yet; the newest head there, generation \
                     {generation}, is one this catalog knows, and the catalog it names there \
                     (its manifest and pieces) was not checked"
                )),
                None => lacking(),
            }
        }
        Some(HeadState::Empty) => Behind::Lacking(format!(
            "{name}: it holds no catalog head, and none is on record there, so no catalog there \
             has the latest version"
        )),
        Some(HeadState::Refused { .. } | HeadState::NotThisDestination(_)) => {
            Behind::Unsettled(format!(
                "{name}: no catalog on record there has the latest version, and what is there \
                 is not what this catalog knows of it"
            ))
        }
        Some(
            HeadState::Unknown(_)
            | HeadState::NoKeyCache(_)
            | HeadState::UnreadableKeyCache { .. }
            | HeadState::NotAdmitted,
        ) => Behind::Unreached(format!(
            "{name}: no catalog on record there has the latest version, and what is \
                 published there could not be looked at or was not checked"
        )),
        None => lacking(),
    })
}

/// What a check found lacking of the published catalogs at `stores`: the
/// catalogs and heads that are `lost`, and the destinations where no catalog
/// published there seals the latest version (a publication there did not go
/// through, or one that was lost was not replaced, or this catalog was
/// recovered and has not published there since): what was backed up last
/// cannot be recovered from there alone, as far as the catalog knows. Each
/// is told by what its newest head in `heads` is ([`behind_at`]).
fn unpublished(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    credits: &PublicationCredits,
    lost: Vec<Lost>,
    heads: &[HeadReport],
) -> Result<Gaps> {
    let ids: Vec<i64> = stores
        .iter()
        .map(|dest| dest.id)
        .filter(|id| !credits.inconsistent.iter().any(|(dest, _)| dest == id))
        .collect();
    let mut by_destination = Vec::new();
    let mut lacking = Vec::new();
    let mut since_recovery = Vec::new();
    let mut not_looked_at = Vec::new();
    let mut unsettled = Vec::new();
    let mut pending = Vec::new();
    for (id, retention, behind) in catalog.publication_gaps(&ids)? {
        if let Some(dest) = stores.iter().find(|dest| dest.id == id) {
            let alone = !lost.iter().any(|lost| lost.dest_id == id);
            if retention {
                // A pending retention raises the seal on purpose, so a seal
                // gap there may be only that, or also a copy no published
                // catalog maps: recovery from there is not confirmed.
                by_destination.push((id, "retention_pending"));
                pending.push(if behind && alone {
                    format!(
                        "{}: retention publication is pending; recovering the latest version \
                         from there alone is not confirmed until it is published",
                        dest.display_name()
                    )
                } else {
                    format!("{}: retention publication is pending", dest.display_name())
                });
            } else if behind && alone {
                match behind_at(catalog, dest, heads)? {
                    Behind::Lacking(told) => {
                        by_destination.push((id, "unsealed"));
                        lacking.push(told);
                    }
                    Behind::SinceRecovery(told) => {
                        by_destination.push((id, "unpublished_since_recovery"));
                        since_recovery.push(told);
                    }
                    Behind::Unreached(told) => {
                        by_destination.push((id, "unreached"));
                        not_looked_at.push(told);
                    }
                    Behind::Unsettled(told) => {
                        by_destination.push((id, "unsettled"));
                        unsettled.push(told);
                    }
                }
            }
        }
    }
    for lost in lost {
        by_destination.push((lost.dest_id, "lost"));
        lacking.push(lost.what);
    }
    lacking.sort();
    since_recovery.sort();
    not_looked_at.sort();
    unsettled.sort();
    pending.sort();
    Ok(Gaps {
        by_destination,
        lacking,
        since_recovery,
        unreached: not_looked_at,
        unsettled,
        pending,
    })
}

/// What the object `key` at `store` is, against `digest`, as far as `depth`
/// says: by its size, or by its bytes.
async fn look_at<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
    depth: Depth,
) -> BlobCopy<()> {
    // A look of another size is read before it is believed (see
    // [`copy_at`]).
    match depth {
        Depth::Bytes | Depth::Part(_) => read_publication_object(store, key, digest).await,
        Depth::Size => match store.head(key).await {
            Ok(None) => BlobCopy::Gone,
            Ok(Some(meta)) if meta.size != digest.len => {
                read_publication_object(store, key, digest).await
            }
            Ok(Some(_)) => BlobCopy::Blob(()),
            Err(err) => BlobCopy::Unread(err),
        },
    }
}

async fn read_publication_object<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
) -> BlobCopy<()> {
    check_object(store, key, digest)
        .await
        .unwrap_or_else(BlobCopy::Unread)
}

/// Publish what a repair changed at the admitted `stores`, and what one of
/// them is owed of earlier work; what could not be published is a trouble,
/// and so is what was left pending of an earlier publication (`resumed`) and
/// could not be taken up, where this one did not take its place. A catalog
/// that was `lost` at a destination is republished there if a newer
/// publication went through there since, and still lost otherwise.
impl packs::Checks<'_> {
    async fn publish(
        self,
        publisher: &Publisher<'_>,
        outlets: &[Outlet<'_>],
        resumed: Troubles,
        lost: Vec<Lost>,
        report: &mut VerifyReport,
    ) -> Result<()> {
        if let Some(progress) = self.progress {
            progress.show(crate::engine::progress::Phase::Publish);
        }
        report.stop_reason = "Repair could not finish publishing the catalog";
        let outcome = publish(publisher, outlets).await;
        if let Some(progress) = self.progress {
            progress.show(crate::engine::progress::Phase::Idle);
        }
        let outcome = outcome?;
        for outlet in outlets {
            if let Some(site) = report.site(outlet.dest_id) {
                site.catalog.republished = Some(false);
            }
        }
        // Compare credits after both new and resumed publications.
        let credits = publisher.recorder.call(SqliteCatalog::destinations).await?;
        for destination in &credits {
            if let Some(site) = report.site(destination.id)
                && let Some(before) = site.catalog.credited_generation
                && u64::try_from(destination.heads.acked_gen).is_ok_and(|acked| acked > before)
            {
                site.catalog.reason = None;
            }
        }
        // A newer confirmed publication puts the lost generation right.
        for lost in lost {
            let replaced = credits.iter().any(|destination| {
                destination.id == lost.dest_id
                    && u64::try_from(destination.heads.acked_gen)
                        .is_ok_and(|acked| acked > lost.generation)
            });
            if let Some(site) = report.site(lost.dest_id) {
                site.catalog.republished = Some(replaced);
                if !replaced {
                    site.catalog.gap = Some("lost");
                }
            }
            if replaced {
                report.republished.push(lost.what);
            } else {
                report.lost_catalogs.push(lost.what);
            }
        }
        let outstanding = outcome.outstanding(resumed);
        for (id, _) in outstanding.iter().chain(&outcome.troubles) {
            if let Some(site) = report.site(*id) {
                site.reason
                    .get_or_insert("Catalog publication did not finish");
            }
        }
        report.troubles.extend(
            outstanding
                .into_iter()
                .chain(outcome.troubles)
                .map(|(_, trouble)| trouble),
        );
        Ok(())
    }
}

/// Make the admitted `stores` ready for a repair: what a run or a repair that
/// was stopped left of its writes is reconciled there, and the publications
/// pending there are taken up. Gives, by destination, which writes could not
/// be told, and why a pending publication could not be taken up.
async fn ready_stores(
    publisher: &Publisher<'_>,
    stores: &[Dest],
    outlets: &[Outlet<'_>],
    report: &mut VerifyReport,
) -> Result<(Troubles, Troubles)> {
    report.scratch_warnings =
        work_scratch::existing_warnings(publisher.config_dir, publisher.scratch.directory());
    report.probe_warnings.extend(
        stores
            .iter()
            .filter_map(|at| destination::probe_warning(&at.store)),
    );
    let reconciled = reconcile_stores(
        publisher.recorder,
        stores,
        publisher.scratch,
        &mut report.troubles,
    )
    .await?;
    let resumed = resume(publisher, outlets).await?;
    Ok((reconciled, resumed))
}

/// The admitted `stores`, as a publication reaches them.
fn outlets<'a>(stores: &'a [Dest], blocked: &HashSet<i64>) -> Vec<Outlet<'a>> {
    stores
        .iter()
        .filter(|dest| !blocked.contains(&dest.id))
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
    let owner = rustix::fs::stat(catalog.db_path())?.st_uid;
    for destination in configured {
        // What is at an S3 destination that was never enrolled is not known
        // to be the backup's: it is not looked at, not even by a check.
        if destination.kind == crate::storage::DestinationKind::S3 && destination.ident.is_none() {
            unopened.push(Refusal {
                id: destination.id,
                identified: None,
                unavailable: true,
                reason: "Destination was never enrolled",
                why: format!(
                    "{} was never enrolled (`backup edit` removes it and adds it again); \
                     nothing there was checked or repaired",
                    destination.label()
                ),
            });
            continue;
        }
        let store = match Store::open(destination.kind, &destination.target, &namespace) {
            Ok(Some(store)) => store.for_owner(owner),
            Ok(None) => {
                tracing::warn!("{}", crate::storage::skipped(&destination.label()));
                continue;
            }
            Err(err) => {
                unopened.push(Refusal {
                    id: destination.id,
                    identified: None,
                    unavailable: true,
                    reason: if crate::storage::not_mounted(&err) {
                        DISK_ABSENT
                    } else {
                        "Destination could not be opened"
                    },
                    why: format!(
                        "{}: {err:#}; nothing there was checked or repaired",
                        destination.display_label()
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
            admitted_tip: None,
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
                admitted_tip: admission.tip,
                ..dest
            }),
            Err(err) => {
                let id = dest.id;
                let identified =
                    destination::identified_store(&err).map(|store| Dest { store, ..dest });
                refused.push(Refusal {
                    id,
                    unavailable: identified.is_none(),
                    identified,
                    reason: destination::admission_reason(&err),
                    why: format!("{err:#}; the destination cannot be written"),
                });
            }
        }
    }
    Ok((admitted, refused))
}

/// A destination that a repair refused.
struct Refusal {
    id: i64,
    reason: &'static str,
    unavailable: bool,
    /// When it holds its own marker: the destination, its store held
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
    admitted_tip: Option<destination::Tip>,
}

impl Dest {
    fn display_name(&self) -> String {
        crate::utils::format::escaped_text(&self.name)
    }
}

/// What a repair works with.
#[derive(Clone, Copy)]
struct Repair<'a> {
    catalog: &'a SqliteCatalog,
    /// Records the writes and the copies they make.
    recorder: &'a Recorder,
    naming_key: &'a NamingKey,
    /// Where a pack that is passed on is kept meanwhile.
    scratch: &'a Scratch,
}

#[cfg(test)]
mod tests {
    mod heads;
    mod paged_publication;
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created as create},
            run::{IgnoreRules, RunBackupRequest, run},
            testing::{Stepper, TempRoot, first_pack, make_namespace, pack_path, stepping_runtime},
            wkey,
        },
        storage::PackHash,
        utils::hash::blake3_keyed_bytes,
    };
    use crate::{storage::spool::Spooled, utils::hash::ContentId};
    use anyhow::{Context, anyhow};
    use bip39::{Language, Mnemonic};
    use std::{fs, path::PathBuf};

    #[test]
    fn mixed_ownership_checks_use_external_private_scratch() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        for root_catalog in [true, false] {
            let root = tempfile::tempdir()?;
            let cfg = crate::engine::testing::temp_config_in(root.path())?;
            let db = cfg.path().join("t.db");
            fs::write(&db, "")?;
            rustix::fs::chown(
                if root_catalog { cfg.path() } else { &db },
                Some(rustix::fs::Uid::from_raw(65534)),
                None,
            )?;
            let (scratch, _guard) = scratch_for(false, None, &db)?;
            let path = scratch.directory();
            assert_eq!(
                (path.parent(), path.metadata()?.mode() & 0o777),
                (Some(std::env::temp_dir().as_path()), 0o700)
            );
            let preview = crate::engine::prune::preview_scratch(&db)?;
            assert_eq!(
                preview.path().parent(),
                Some(std::env::temp_dir().as_path())
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_publication_size_mismatch_is_checked_by_reading_the_object() -> Result<()> {
        use crate::storage::{Generation, s3::mock::Answer};
        let (mock, store) = crate::storage::s3::mocked().await?;
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(3000).collect();
        let digest = BlobDigest::of(&bytes);
        let generation = Generation::new(1)?;
        let head = ObjectKey::Head(generation);
        let catalog = ObjectKey::CatalogManifest(digest);
        for key in [&head, &catalog] {
            store
                .create_spooled(key, &Spooled::of(bytes.clone()))
                .await?;
        }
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
        for key in [&head, &catalog] {
            assert!(matches!(
                look_at(&store, key, digest, Depth::Size).await,
                BlobCopy::Blob(())
            ));
        }
        Ok(())
    }

    struct Fixture {
        tmp: TempRoot,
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
        build_with(files, dest_count, with_s3, |_| Ok(())).await
    }

    async fn build_with(
        files: &[(&str, &[u8])],
        dest_count: usize,
        with_s3: bool,
        before_run: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Fixture> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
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
            retention: Vec::new(),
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

        before_run(&cfg)?;
        run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;

        Ok(Fixture {
            tmp,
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

    /// Destinations enough to run out of descriptors if each held a file.
    const MANY: usize = 72;

    #[test]
    fn publication_credits_many_destinations_under_a_low_descriptor_limit() -> Result<()> {
        use rustix::process::{Resource, Rlimit, setrlimit};

        const CHILD: &str = "BACKUP_TEST_PUBLICATION_NOFILE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let (_, module) = module_path!()
                .split_once("::")
                .context("missing test module")?;
            let test = format!(
                "{module}::publication_credits_many_destinations_under_a_low_descriptor_limit"
            );
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", &test, "--nocapture"])
                .env(CHILD, "1")
                .output()?;
            assert!(
                output.status.success() && output.stdout.starts_with(b"\nrunning 1 test\n"),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        // Both limits are set in the child because a scan raises the soft limit.
        // The run holds two directories per destination and two files per
        // connection of its pool. The third per destination is room for what
        // else is open, handles that SQLite keeps of closed connections
        // included. Holding one more file per destination uses all of it up.
        let limit = u64::try_from(3 * MANY)? + 2 * u64::from(crate::db::sqlite::pool_size()?);
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(credit_many_destinations())
    }

    async fn credit_many_destinations() -> Result<()> {
        use crate::engine::publish::paged_testing::{Event, with_hook};

        let fx = build(&[], MANY, false).await?;
        assert_eq!(acked(&fx)?, vec![1; MANY]);
        let ran = with_hook(
            |event| {
                anyhow::ensure!(event != Event::Kept, "stop before sending");
                Ok(())
            },
            run_again(&fx),
        )
        .await;
        assert!(ran.is_err_and(|err| format!("{err:#}").contains("stop before sending")));
        assert_eq!(fx.catalog()?.pending_paged_publications()?.len(), MANY);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(acked(&fx)?, vec![2; MANY]);
        assert_eq!(fx.catalog()?.pending_paged_publications()?, []);
        Ok(())
    }

    impl Fixture {
        /// The backup's lock, as a repair is given it.
        fn lock(&self) -> Result<CatalogLock> {
            CatalogLock::try_acquire(&self.cfg, "t")
        }

        fn store(&self, index: usize) -> Result<PackFiles<'_>> {
            Ok(PackFiles {
                catalog: self.catalog()?,
                destination: self
                    .dests
                    .get(index)
                    .ok_or_else(|| anyhow!("no destination {index}"))?,
            })
        }

        fn counted_pack_paths(&self, index: usize) -> Result<Vec<PathBuf>> {
            let catalog = self.catalog()?;
            let dest = catalog
                .destinations()?
                .get(index)
                .cloned()
                .ok_or_else(|| anyhow!("no destination {index}"))?;
            let root = self
                .dests
                .get(index)
                .ok_or_else(|| anyhow!("no destination path"))?;
            catalog
                .packs_page(dest.id, i64::MIN, 1000)?
                .iter()
                .map(|pack| pack_path(root, pack.hash))
                .collect()
        }
    }

    struct PackFiles<'a> {
        catalog: SqliteCatalog,
        destination: &'a Path,
    }

    impl PackFiles<'_> {
        fn path(&self, id: &ContentId) -> Result<PathBuf> {
            pack_path(self.destination, first_pack(&self.catalog, id)?.pack)
        }

        fn get(&self, id: &ContentId) -> Result<Vec<u8>> {
            Ok(fs::read(self.path(id)?)?)
        }

        fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<()> {
            Ok(fs::write(self.path(id)?, bytes)?)
        }

        fn remove(&self, id: &ContentId) -> Result<()> {
            Ok(fs::remove_file(self.path(id)?)?)
        }

        fn exists(&self, id: &ContentId) -> bool {
            self.path(id).is_ok_and(|path| path.is_file())
        }
    }

    async fn restore_content(fx: &Fixture, id: &ContentId) -> Result<Vec<u8>> {
        use crate::engine::restore::{RestoreOptions, restore, select};
        let catalog = fx.catalog()?;
        let version = catalog
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        let entry = catalog
            .restore_entries(version)?
            .into_iter()
            .find(|entry| entry.hash == *id)
            .ok_or_else(|| anyhow!("no file for {id}"))?;
        let into = tempfile::tempdir_in(fx.tmp.path())?;
        let selection = select(&fx.cfg, "t", Some(entry.path.as_os_str()), Some(version))?
            .ok_or_else(|| anyhow!("nothing selected"))?;
        let report = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: None,
                into: into.path().to_path_buf(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        Ok(fs::read(into.path().join(entry.path.strip_prefix("/")?))?)
    }

    impl Fixture {
        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        fn holders(&self, hash: PackHash) -> Result<Vec<i64>> {
            let raw = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            let mut query = raw.prepare(
                "SELECT c.dest_id FROM PackCopies AS c JOIN Packs USING (pack_id)
                 WHERE Packs.hash = ?1 ORDER BY c.dest_id",
            )?;
            let holders = query
                .query_map([hash.as_bytes()], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(holders)
        }

        fn copies(&self, id: &ContentId) -> Result<Vec<bool>> {
            let holders = self.holders(first_pack(&self.catalog()?, id)?.pack)?;
            Ok(self
                .catalog()?
                .destinations()?
                .iter()
                .map(|dest| holders.contains(&dest.id))
                .collect())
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

    /// Change one bit of a stored pack where it lies: the size stays.
    fn flip_a_bit(store: &PackFiles<'_>, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id)?;
        let last = bytes.last_mut().ok_or_else(|| anyhow!("an empty pack"))?;
        *last ^= 1;
        store.put(id, &bytes)
    }

    /// Cut the last byte off a stored pack.
    fn cut_short(store: &PackFiles<'_>, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id)?;
        bytes.pop();
        store.put(id, &bytes)
    }

    /// A check as `verify --deep` runs it: every copy is read. It is given no
    /// lock and no naming key, so it needs no secret.
    async fn deep_check(fx: &Fixture) -> Result<VerifyReport> {
        verify_to(&fx.cfg, "t", None, None, Depth::Bytes, None).await
    }

    #[tokio::test]
    async fn issue_70_deep_verify_counts_pack_copies_not_deduplicated_names() -> Result<()> {
        use crate::engine::progress::Count;
        let data = b"two names, one pack";
        let fx = build(&[("a", data), ("b", data)], 1, false).await?;
        let id = blake3_keyed_bytes(data, &fx.naming_key);
        let len = fs::metadata(fx.store(0)?.path(&id)?)?.len();
        for missing in [false, true] {
            if missing {
                fx.store(0)?.remove(&id)?;
            }
            let progress = Progress::default();
            let report = verify_reporting(
                &fx.cfg,
                "t",
                None,
                None,
                Depth::Bytes,
                None,
                Reporting {
                    progress: Some(&progress),
                    ..Reporting::default()
                },
            )
            .await?;
            assert_eq!(report.pack_copies.missing, usize::from(missing));
            assert!(progress.snapshot().is_none());
            let sample = progress
                .counting_snapshot()
                .ok_or_else(|| anyhow!("missing pack progress"))?;
            assert_eq!((sample.items, sample.bytes), (Some(1), Some(len)));
            assert_eq!(
                sample.done,
                Count {
                    items: 1,
                    bytes: len
                }
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_deep_repair_credits_damaged_and_missing_copies_before_repair() -> Result<()> {
        let fx = setup(2).await?;
        fs::write(fx.src.join("second"), b"a separate pack")?;
        run_again(&fx).await?;
        let damaged = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let missing = blake3_keyed_bytes(b"a separate pack", &fx.naming_key);
        let last = fx.store(1)?;
        let catalog = fx.catalog()?;
        let last_dest = catalog
            .destinations()?
            .pop()
            .context("missing last destination")?
            .id;
        assert_eq!(catalog.packs_page(last_dest, i64::MIN, 3)?.len(), 2);
        let bytes =
            fs::metadata(last.path(&damaged)?)?.len() + fs::metadata(last.path(&missing)?)?.len();
        cut_short(&last, &damaged)?;
        last.remove(&missing)?;
        let meter = Progress::default();
        let report = verify_reporting(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
            Reporting {
                progress: Some(&meter),
                ..Reporting::default()
            },
        )
        .await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (2, 1));
        assert_eq!(report.repaired_by_copy, 2);
        assert!(meter.snapshot().is_none());
        let checked = meter.counting_snapshot().context("no pack checks")?;
        assert_eq!((checked.done.items, checked.done.bytes), (2, bytes));
        assert_eq!((checked.items, checked.bytes), (Some(2), Some(bytes)));
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_counted_pack_work_agrees_with_each_page_boundary() -> Result<()> {
        let fx = setup(2).await?;
        fs::write(fx.src.join("second"), b"a separate pack")?;
        run_again(&fx).await?;
        let catalog = fx.catalog()?;
        let [first, second] = catalog
            .destinations()?
            .try_into()
            .map_err(|_| anyhow!("expected two destinations"))?;
        let gone = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(1)?.remove(&gone)?;
        verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        let total = |dest, last| {
            catalog
                .packs_page_with_total(dest, i64::MIN, 1, Some(last))
                .map(|(_, total)| total)
        };
        for destination in [first.id, second.id] {
            let (mut first, mut items, mut bytes) = (i64::MIN, 0, 0);
            assert_eq!(total(destination, first)?, Some((0, 0)));
            while let Some(pack) = catalog.packs_page(destination, first, 1)?.pop() {
                items += 1;
                bytes += pack.len;
                assert_eq!(total(destination, pack.id)?, Some((items, bytes)));
                first = pack.id + 1;
            }
            assert!(items >= 2);
            assert_eq!(total(destination, i64::MAX)?, Some((items, bytes)));
        }
        rusqlite::Connection::open(catalog.db_path())?
            .execute_batch("DROP INDEX idx_packcopies_destination")?;
        let (page, total) = catalog.packs_page_with_total(first.id, i64::MIN, 1, Some(i64::MAX))?;
        assert_eq!(page.len(), 1);
        assert_eq!(total, None);
        Ok(())
    }

    /// A copy that was cut short is not the blob: the size that the destination
    /// gives is enough to tell, so a check that reads nothing finds it. A
    /// repair takes the copy off record, leaves the object in place, and
    /// puts the healthy encoding from the second destination in a new pack.
    #[tokio::test]
    async fn a_copy_cut_short_is_found_by_its_size() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        let whole = fx.store(1)?.get(&id)?;
        cut_short(&fx.store(0)?, &id)?;
        let uploaded = true;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        // The damaged copy is named by its object, as the store names it.
        let [named] = report.lost_copies.as_slice() else {
            anyhow::bail!("not one copy named: {:?}", report.lost_copies);
        };
        let object = named
            .split_once(": ")
            .and_then(|(_, rest)| rest.strip_suffix(" (damaged)"))
            .ok_or_else(|| anyhow!("not a damaged copy: {named}"))?;
        assert!(
            object.contains("/packs/") && Path::new(object).is_file(),
            "{named}"
        );
        // A check records nothing.
        assert_eq!(fx.copies(&id)?, vec![uploaded, uploaded]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert!(report.troubles.is_empty());
        assert_ne!(fx.store(0)?.get(&id)?, whole);
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert!(report.troubles.is_empty());
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.held()?, vec![true, true]);

        let report = deep_check(&fx).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));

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
        fs::remove_file(fx.src.join("a.txt"))?;
        let whole = fx.store(1)?.get(&id)?;
        flip_a_bit(&fx.store(0)?, &id)?;
        let uploaded = true;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));

        let report = deep_check(&fx).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(fx.copies(&id)?, vec![uploaded, uploaded]);
        assert_ne!(fx.store(0)?.get(&id)?, whole);

        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(report.repaired_by_copy, 1);
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_ne!(fx.store(0)?.get(&id)?, whole);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);

        Ok(())
    }

    /// The copy a repair works from is read and compared, also without
    /// A copy that is gone is named by the object that is not there.
    #[tokio::test]
    async fn a_gone_copy_is_named() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        let [named] = report.lost_copies.as_slice() else {
            anyhow::bail!("not one copy named: {:?}", report.lost_copies);
        };
        let object = named
            .split_once(": ")
            .and_then(|(_, rest)| rest.strip_suffix(" (gone)"))
            .ok_or_else(|| anyhow!("not a gone copy: {named}"))?;
        assert!(
            object.contains("/packs/") && !Path::new(object).exists(),
            "{named}"
        );
        Ok(())
    }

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
        let old = fx.store(0)?.path(&id)?;
        flip_a_bit(&fx.store(0)?, &id)?;
        let damaged = fs::read(&old)?;
        fx.store(1)?.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (2, 1));
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 2));
        assert_eq!(fs::read(old)?, damaged);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);

        // Without it: the damaged copy stays where it is and goes nowhere,
        // whether a look tells that it is damaged or only reading it does.
        for cut in [true, false] {
            let fx = setup(2).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            if cut {
                cut_short(&fx.store(0)?, &id)?;
            } else {
                flip_a_bit(&fx.store(0)?, &id)?;
            }
            fx.store(1)?.remove(&id)?;
            fs::remove_file(fx.src.join("a.txt"))?;

            let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
            assert_eq!(report.unrecoverable, vec![id.to_hex()]);
            assert_eq!((report.pack_copies.missing, report.damaged), (2, 1));
            assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
            assert!(!fx.store(1)?.exists(&id));
            assert_eq!(report.missing, 2);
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
        let good = fx.store(1)?.get(&id)?;
        catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, second)?;
        flip_a_bit(&fx.store(0)?, &id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        Ok((fx, id, good))
    }

    /// The only good copy is unrecorded. Repair reads it and writes fresh
    /// packs at both destinations, leaving the old object as fallback.
    #[tokio::test]
    async fn a_good_copy_without_a_record_is_the_one_to_work_from() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.missing, 0);
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(report.from_unrecorded, 2);
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (2, 0));
        assert_eq!(fx.store(1)?.get(&id)?, good);
        assert_ne!(fx.store(0)?.get(&id)?, good);
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);

        Ok(())
    }

    /// A blob that is a link, here to a good copy elsewhere, is not a copy: it
    /// may lead to another disk. A repair does not work from it, and leaves
    /// what it leads to as it is.
    #[tokio::test]
    async fn a_pack_that_is_a_link_is_not_worked_from() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        let unrecorded = pack_file(&fx, 1, &id)?;
        let elsewhere = fx.cfg.join("elsewhere");
        fs::rename(&unrecorded, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &unrecorded)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.unrecoverable, vec![id.to_hex()]);
        assert_eq!(report.from_unrecorded, 0);
        assert_eq!(fs::read(&elsewhere)?, good);

        Ok(())
    }

    /// A found copy remains off record. Fresh packs supply both destinations.
    #[tokio::test]
    async fn a_copy_without_a_record_supplies_fresh_packs() -> Result<()> {
        let (fx, id, good) = only_an_unrecorded_copy_is_good().await?;
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (2, 2));
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.store(1)?.get(&id)?, good);
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);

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
        let unrecorded = pack_file(&fx, 1, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a pack without a directory"))?;
        if !deny_access(shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert!(fx.store(1)?.catalog.content_manifest(&id).is_ok());
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot check pack")),
            "{:?}",
            report.troubles
        );

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (2, 2));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(fx.held()?, vec![true, true]);

        // With the source, and nothing at the first: sealed again where it can
        // be written.
        let (fx, id, _) = only_an_unrecorded_copy_is_good().await?;
        fs::write(fx.src.join("a.txt"), b"hello world")?;
        fx.store(0)?.remove(&id)?;
        let unrecorded = pack_file(&fx, 1, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a pack without a directory"))?;
        if !deny_access(shard)? {
            return Ok(());
        }
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert_eq!(report.repaired_by_reseal, 1);
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot check pack")),
            "{:?}",
            report.troubles
        );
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
        catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, third)?;
        fx.store(1)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let recorded = pack_file(&fx, 0, &id)?;
        let unrecorded = pack_file(&fx, 2, &id)?;
        let shard = unrecorded
            .parent()
            .ok_or_else(|| anyhow!("a pack without a directory"))?;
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
                [read, look] if read.contains("read error for pack") && look.contains("cannot check pack")
            ),
            "{troubles:?}"
        );
        assert_eq!(fx.held()?, vec![true, false, false]);

        Ok(())
    }

    /// What is at a destination without a record is worked from only when it
    /// is the blob on record. A replacement pack can use a good copy
    /// elsewhere or reseal the source if no destination can supply it.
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
        let good = fx.store(0)?.get(&id)?;
        let source = fx.src.join("a.txt");
        fs::remove_file(&source)?;
        let lose_second = || catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, second);

        // The same size and other bytes, with a good copy on record elsewhere.
        lose_second()?;
        flip_a_bit(&fx.store(1)?, &id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (0, 1));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_ne!(fx.store(1)?.get(&id)?, good);
        assert_eq!(fx.held()?, vec![true, true]);

        // With no good copy anywhere, the source supplies chunks in a new pack.
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let path = fx.store(1)?.path(&id)?;
        fx.catalog()?
            .record_pack_lost(first_pack(&fx.catalog()?, &id)?.pack, second)?;
        flip_a_bit(&fx.store(1)?, &id)?;
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_reseal), (0, 2));
        assert_ne!(fs::read(path)?, good);
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);

        Ok(())
    }

    /// A run of the backup in `fx`, as the next command after one that was
    /// stopped.
    async fn run_again(fx: &Fixture) -> Result<crate::engine::run::RunBackupResult> {
        run_again_in(fx, None).await
    }

    async fn run_again_in(
        fx: &Fixture,
        temp_dir: Option<PathBuf>,
    ) -> Result<crate::engine::run::RunBackupResult> {
        run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await
    }

    /// Every destination of the backup in `fx` is removed and added again, the
    /// first with the blobs it had, the others emptied: nothing is counted
    /// anywhere.
    fn add_every_destination_again(fx: &Fixture, id: &ContentId) -> Result<()> {
        let dests: Vec<&Path> = fx.dests.iter().map(PathBuf::as_path).collect();
        for index in 1..dests.len() {
            fx.store(index)?.remove(id)?;
        }
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[])?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &dests)?;
        assert_eq!(fx.held()?, vec![false; dests.len()]);
        Ok(())
    }

    #[tokio::test]
    async fn a_destination_added_again_keeps_its_packs_after_repair() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let pack = fx.store(0)?.get(&id)?;
        add_every_destination_again(&fx, &id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.from_unrecorded, report.repaired_by_reseal), (2, 0));
        assert_eq!(fx.store(0)?.get(&id)?, pack);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);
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

    fn allocated_generation(fx: &Fixture) -> Result<u64> {
        let db = rusqlite::Connection::open_with_flags(
            fx.cfg.join("t.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let generation: i64 =
            db.query_row("SELECT catalog_gen FROM Generations", [], |row| row.get(0))?;
        Ok(u64::try_from(generation)?)
    }

    /// What the publication directory keeps.
    fn kept_ciphertext(fx: &Fixture) -> Result<Vec<String>> {
        let directory = crate::engine::publish::publication_dir(&fx.cfg, "t");
        let mut names = fs::read_dir(directory)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.retain(|name| Path::new(name).extension() != Some(std::ffi::OsStr::new("state")));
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

    fn manifest_path(namespace: &Path, digest: BlobDigest) -> Result<PathBuf> {
        let hash = hex::encode(digest.hash);
        Ok(namespace
            .join("catalog-manifests")
            .join(hash.get(..2).context("no shard")?)
            .join(hash))
    }

    fn manifest_at(fx: &Fixture, dest: usize, generation: u64) -> Result<PathBuf> {
        use crate::engine::catalog_pages::head::Head;
        let namespace =
            crate::engine::testing::namespace_dir(fx.dests.get(dest).context("missing disk")?)?;
        let ident = fx
            .catalog()?
            .destinations()?
            .get(dest)
            .and_then(|dest| dest.ident)
            .context("missing identity")?;
        let head = Head::decode(
            &fx.keys.catalog_key,
            &fs::read(namespace.join("heads").join(generation.to_string()))?,
            Generation::new(generation)?,
            ident,
        )?;
        manifest_path(&namespace, head.manifest)
    }

    fn pending_manifest(
        fx: &Fixture,
        generation: u64,
    ) -> Result<(PendingPagedPublication, PathBuf)> {
        let at = fx
            .catalog()?
            .pending_paged_publications()?
            .into_iter()
            .find(|at| at.generation == generation)
            .context("no pending publication")?;
        let path = crate::engine::publish::publication_dir(&fx.cfg, "t")
            .join(format!("{generation}.{}.manifest", at.publication.dest_id));
        Ok((at, path))
    }

    async fn catalog_piece_hashes(fx: &Fixture, dest: usize) -> Result<HashSet<[u8; 32]>> {
        let target = fx.dests.get(dest).context("missing disk")?;
        let namespace = crate::engine::testing::namespace_dir(target)?;
        let store = crate::storage::local::LocalStore::new(namespace);
        let pieces = store
            .list_catalog_objects(crate::storage::CatalogObjects::Pieces)
            .await?;
        Ok(pieces.into_iter().map(|piece| piece.hash).collect())
    }

    async fn assert_kept_ciphertext(fx: &Fixture, before: &HashSet<[u8; 32]>) -> Result<()> {
        let (at, _) = pending_manifest(fx, 2)?;
        let generation = at.generation;
        let dest = at.publication.dest_id;
        let mut expected = vec![
            format!("{generation}.{dest}.head"),
            format!("{generation}.{dest}.manifest"),
        ];
        let after = catalog_piece_hashes(fx, 1).await?;
        assert!(after.is_superset(before));
        assert_ne!(&after, before);
        for hash in after.difference(before).map(hex::encode) {
            expected.push(format!("{generation}.{dest}.{hash}.piece"));
        }
        expected.sort_unstable();
        assert_eq!(kept_ciphertext(fx)?, expected);
        Ok(())
    }

    async fn conflict_on_manifest<T>(
        fx: &Fixture,
        dest: usize,
        generation: u64,
        future: impl Future<Output = Result<T>>,
    ) -> Result<(T, PathBuf)> {
        use crate::engine::publish::paged_testing::{Event, with_hook};
        let id = fx
            .catalog()?
            .destinations()?
            .get(dest)
            .context("missing destination")?
            .id;
        let namespace =
            crate::engine::testing::namespace_dir(fx.dests.get(dest).context("missing disk")?)?;
        let directory = crate::engine::publish::publication_dir(&fx.cfg, "t");
        let kept = directory.join(format!("{generation}.{id}.manifest"));
        let placed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let remembered = placed.clone();
        let ran = with_hook(
            move |event| {
                if event == Event::Kept {
                    let path = manifest_path(&namespace, BlobDigest::of(&fs::read(&kept)?))?;
                    fs::create_dir_all(path.parent().context("no shard")?)?;
                    fs::write(&path, b"left by another host")?;
                    *remembered
                        .lock()
                        .map_err(|_| anyhow!("conflict path lock"))? = Some(path);
                }
                Ok(())
            },
            future,
        )
        .await?;
        let path = placed
            .lock()
            .map_err(|_| anyhow!("conflict path lock"))?
            .take()
            .context("manifest conflict was not placed")?;
        Ok((ran, path))
    }

    /// Every run publishes the catalog at each destination: a generation of
    /// its own, whose head names the destination and the sealed catalog,
    /// which opens with the mnemonic to the catalog that has the version. The
    /// destinations are then credited with it, and the version is sealed
    /// there; nothing stays kept. A dry run publishes nothing.
    #[tokio::test]
    async fn a_run_publishes_the_catalog_at_every_destination() -> Result<()> {
        use crate::{
            engine::catalog_pages::{head::Head, recovery::assemble},
            storage::Generation,
        };

        let fx = setup(2).await?;
        let catalog = fx.catalog()?;
        let latest = catalog
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        for dest in 0..2 {
            assert_eq!(generations_at(&fx, dest, "heads")?, vec![1]);
            assert!(manifest_at(&fx, dest, 1)?.is_file());
        }
        assert_eq!(acked(&fx)?, vec![1, 1]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());

        let namespace = crate::engine::testing::namespace_dir(
            fx.dests.first().ok_or_else(|| anyhow!("no destination"))?,
        )?;
        let ident = catalog
            .destinations()?
            .first()
            .and_then(|destination| destination.ident)
            .context("no identity")?;
        let head = Head::decode(
            &fx.keys.catalog_key,
            &fs::read(namespace.join("heads/1"))?,
            Generation::new(1)?,
            ident,
        )?;
        let sealed_manifest = fs::read(manifest_at(&fx, 0, 1)?)?;
        assert_eq!(head.version, u64::try_from(latest)?);
        assert_eq!(head.destination, ident);
        assert_eq!(BlobDigest::of(&sealed_manifest), head.manifest);
        let keys = crate::utils::crypto::backup_keys(&fx.mnemonic)?;
        let file = fx.cfg.join("opened.db");
        let output = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&file)?;
        let store = crate::storage::local::LocalStore::new(namespace);
        drop(
            assemble(
                &store,
                head,
                &keys.identity,
                &keys.private_key,
                &Scratch::new(&fx.cfg),
                output,
            )
            .await?,
        );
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
            label: None,
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: true,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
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
        let before = catalog_piece_hashes(&fx, 1).await?;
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
        assert_kept_ciphertext(&fx, &before).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(acked(&fx)?, vec![2, 2]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 2]);
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());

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
        fs::remove_file(pending_manifest(&fx, 2)?.1)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2]);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 3]);
        assert_eq!(acked(&fx)?, vec![2, 3]);
        assert_eq!(sealed(&fx)?, vec![true, true]);
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());

        Ok(())
    }

    /// A pending publication that cannot be taken up at a destination (another
    /// object has the name of its catalog there) is told only until a newer
    /// one reaches the destination: then nothing of it is owed, it is settled,
    /// and its kept catalog goes.
    #[tokio::test]
    async fn a_newer_publication_takes_the_place_of_one_left_pending() -> Result<()> {
        let fx = setup(2).await?;
        let before = catalog_piece_hashes(&fx, 1).await?;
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
        assert_kept_ciphertext(&fx, &before).await?;
        let (at, _) = pending_manifest(&fx, 2)?;
        let namespace =
            crate::engine::testing::namespace_dir(fx.dests.get(1).context("missing disk")?)?;
        let catalog = manifest_path(&namespace, at.publication.manifest)?;
        fs::write(&catalog, b"not the manifest of generation 2")?;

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
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());
        assert_eq!(
            fs::read(&catalog)?,
            b"not the manifest of generation 2",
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
        let namespace =
            crate::engine::testing::namespace_dir(fx.dests.get(1).context("missing disk")?)?;
        let unrelated = manifest_path(&namespace, BlobDigest::of(b"no head"))?;
        fs::create_dir_all(unrelated.parent().context("missing shard")?)?;
        fs::write(&unrelated, b"no head")?;
        let (result, conflict) = conflict_on_manifest(&fx, 0, 2, run_again(&fx)).await?;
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
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());
        assert_eq!(fs::read(conflict)?, b"left by another host");
        assert_eq!(fs::read(unrelated)?, b"no head");

        Ok(())
    }

    #[tokio::test]
    async fn publication_state_missing_from_paged_credit_is_inconclusive_until_repair() -> Result<()>
    {
        use crate::engine::publish::tests::stage_paged;

        let fx = setup(1).await?;
        let (paged, path) = stage_paged(&fx.cfg, 2, true).await?;
        let catalog = fx.catalog()?;
        let before = catalog.credited_publications()?;
        assert!(matches!(before.as_slice(), [credit]
            if credit.generation == 2 && credit.state_digest == paged.state_digest));
        assert_eq!(
            catalog.without_latest_catalog(&[paged.dest_id])?,
            Vec::<i64>::new()
        );
        fs::remove_file(path)?;

        let check = verify(&fx.cfg, "t", None, None).await?;
        assert!(
            matches!(check.troubles.as_slice(), [trouble] if trouble.contains("local publication state"))
        );
        assert_eq!(check.lost_catalogs, Vec::<String>::new());
        assert_eq!(catalog.credited_publications()?, before);

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
        assert_eq!(repaired.lost_catalogs, Vec::<String>::new());
        assert_eq!(repaired.republished, Vec::<String>::new());
        assert!(matches!(repaired.republish_requested.as_slice(), [request]
            if request.contains("republish requested")));
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2, 3]);
        assert_eq!(
            catalog.head_evidence(paged.dest_id, 2)?.ours,
            Some(paged.head)
        );
        assert!(
            matches!(catalog.credited_publications()?.as_slice(), [credit]
            if credit.generation == 3 && !credit.fresh_required)
        );
        assert_eq!(
            catalog.without_latest_catalog(&[paged.dest_id])?,
            Vec::<i64>::new()
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_republication_keeps_paged_credit_and_seals() -> Result<()> {
        use crate::engine::publish::tests::stage_paged;

        let fx = build(
            &[("a.txt", b"hello world"), ("steady", b"unchanged")],
            1,
            false,
        )
        .await?;
        fs::write(fx.src.join("a.txt"), b"changed")?;
        run_again(&fx).await?;
        let (_, path) = stage_paged(&fx.cfg, 3, true).await?;
        fs::remove_file(path)?;

        let catalog = fx.catalog()?;
        let before = catalog.credited_publications()?;
        let (repaired, _) = conflict_on_manifest(
            &fx,
            0,
            4,
            verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())),
        )
        .await?;
        assert_eq!(repaired.lost_catalogs, Vec::<String>::new());
        assert_eq!(repaired.republished, Vec::<String>::new());
        assert!(matches!(repaired.republish_requested.as_slice(), [request]
            if request.contains("republish requested")));
        assert!(
            repaired
                .troubles
                .iter()
                .any(|trouble| trouble.contains("another object"))
        );
        let [credit] = before.as_slice() else {
            return Err(anyhow!("expected one credit"));
        };
        assert_eq!(
            catalog.credited_publications()?,
            [CreditedPublication {
                fresh_required: true,
                ..*credit
            }]
        );
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1, 2, 3]);
        for version in [1, 2] {
            assert!(matches!(catalog.version_seals(version)?.as_slice(), [seal] if seal.sealed));
        }
        for contents in [b"changed".as_slice(), b"unchanged"] {
            let id = blake3_keyed_bytes(contents, &fx.naming_key);
            assert_eq!(restore_content(&fx, &id).await?, contents);
        }
        Ok(())
    }

    #[tokio::test]
    async fn paged_head_is_admitted_after_removing_and_readding_its_marker() -> Result<()> {
        use crate::engine::{publish::tests::stage_paged, testing::set_destinations};

        let fx = setup(1).await?;
        let (paged, path) = stage_paged(&fx.cfg, 2, true).await?;
        let catalog = fx.catalog()?;
        let [disk] = fx.dests.as_slice() else {
            return Err(anyhow!("expected one disk"));
        };
        set_destinations(&fx.cfg, "t", &[])?;
        assert_eq!(catalog.destinations()?.len(), 0);
        assert!(!path.exists());
        set_destinations(&fx.cfg, "t", &[disk])?;

        let configured = catalog.destinations()?;
        let [destination] = configured.as_slice() else {
            return Err(anyhow!("expected one destination"));
        };
        assert_eq!(destination.heads.floor, None);
        assert_eq!(
            catalog.head_evidence(destination.id, 2)?.ours,
            Some(paged.head)
        );
        let namespace = Namespace::of(&catalog.public_key()?);
        let store = Store::open(destination.kind, &destination.target, &namespace)?
            .ok_or_else(|| anyhow!("no store"))?;
        let _lock = fx.lock()?;
        let admitted =
            destination::admit(&catalog, destination, &store, &fx.keys.catalog_key).await?;
        assert_eq!(admitted.seen, 2);
        assert_eq!(catalog.credited_publications()?, []);
        assert_eq!(
            catalog.without_latest_catalog(&[destination.id])?,
            [destination.id]
        );
        Ok(())
    }

    #[test]
    fn missing_pending_paged_state_is_inconclusive_until_cleanup() -> Result<()> {
        use crate::engine::publish::tests::stage_paged;

        stepping_runtime()?.block_on(async {
            let fx = setup(1).await?;
            let (paged, path) = stage_paged(&fx.cfg, 2, false).await?;
            let state = fs::read(&path)?;
            fs::remove_file(&path)?;

            let report = verify(&fx.cfg, "t", None, None).await?;
            let [trouble] = report.troubles.as_slice() else {
                return Err(anyhow!("expected one trouble: {:?}", report.troubles));
            };
            assert!(trouble.contains("pending generation 2"), "{trouble}");
            assert!(trouble.contains("check inconclusive"), "{trouble}");
            assert_eq!(report.lost_catalogs, Vec::<String>::new());
            assert_eq!(acked(&fx)?, [1]);
            assert_eq!(sealed(&fx)?, [true]);
            fs::write(&path, state)?;

            let catalog = fx.catalog()?;
            let configured = catalog.destinations()?;
            let began = Began::of(&catalog, &configured)?;
            let (stores, _) = stores_for(
                &catalog,
                &configured,
                None,
                None,
                None,
                &mut VerifyReport::of(0),
            )
            .await?;
            let scratch = Scratch::new(&fx.cfg);
            let mut report = VerifyReport::of(stores.len());
            let stepper = Stepper::hold().await?;
            // Pause after reading the ledger and before reading the pending state.
            {
                let check = published_last(
                    &catalog,
                    (&stores, std::iter::empty()),
                    packs::Checks::plain(),
                    &began,
                    &mut report,
                    ((&fx.cfg, "t"), &scratch),
                );
                tokio::pin!(check);
                tokio::select! {
                    biased;
                    result = &mut check => return Err(anyhow!("check finished early: {result:?}")),
                    () = std::future::ready(()) => {}
                }
                {
                    let _lock = fx.lock()?;
                    catalog.cancel_paged_publication(paged.dest_id, 2)?;
                    fs::remove_file(path)?;
                }
                drop(stepper);
                check.await?;
            }
            assert!(report.troubles.is_empty(), "{:?}", report.troubles);
            assert_eq!(report.lost_catalogs, Vec::<String>::new());
            assert_eq!(acked(&fx)?, [1]);
            Ok(())
        })
    }

    #[tokio::test]
    async fn paged_credit_checks_remote_head_and_manifest() -> Result<()> {
        use crate::engine::publish::tests::stage_paged;

        let fx = setup(1).await?;
        let (paged, _) = stage_paged(&fx.cfg, 2, true).await?;
        let [disk] = fx.dests.as_slice() else {
            return Err(anyhow!("expected one disk"));
        };
        let namespace = crate::engine::testing::namespace_dir(disk)?;
        let manifest = hex::encode(paged.manifest.hash);
        let shard = manifest.get(..2).context("manifest shard")?;
        let path = namespace
            .join("catalog-manifests")
            .join(shard)
            .join(manifest);
        let valid = fs::read(&path)?;
        fs::write(&path, vec![0; valid.len()])?;
        let shallow = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(shallow.lost_catalogs, Vec::<String>::new());
        assert!(shallow.troubles.is_empty());
        let deep = deep_check(&fx).await?;
        assert!(
            matches!(deep.lost_catalogs.as_slice(), [loss] if loss.contains("manifest 2 is damaged"))
        );

        fs::write(&path, valid)?;
        fs::remove_file(namespace.join("heads/2"))?;
        let shallow = verify(&fx.cfg, "t", None, None).await?;
        assert!(
            matches!(shallow.lost_catalogs.as_slice(), [loss] if loss.contains("head 2 is gone"))
        );
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(
            matches!(repaired.lost_catalogs.as_slice(), [loss] if loss.contains("head 2 is gone"))
        );
        assert_eq!(acked(&fx)?, [0]);
        assert_eq!(sealed(&fx)?, [false]);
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
        let catalog = manifest_at(&fx, 1, 1)?;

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
                .all(|lost| lost.contains("manifest 1 is damaged")),
            "{:?}",
            report.lost_catalogs
        );

        fs::remove_file(&catalog)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert!(
            report
                .lost_catalogs
                .iter()
                .all(|lost| lost.contains("manifest 1 is gone")),
            "{:?}",
            report.lost_catalogs
        );
        assert_eq!(report.lost_catalogs.len(), 1);
        assert_eq!(sealed(&fx)?, vec![true, true], "a check records nothing");

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.republished.len(), 1);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(generations_at(&fx, 0, "heads")?, vec![1]);
        assert!(manifest_at(&fx, 1, 2)?.is_file());
        assert_eq!(acked(&fx)?, vec![1, 2]);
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
        fs::remove_file(manifest_at(&fx, 1, 1)?)?;
        let catalogs = namespace.join("catalog-manifests");
        let Some(denied) = Denied::all(&catalogs)? else {
            return Ok(());
        };
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        let checked = verify(&fx.cfg, "t", None, None).await;
        drop(denied);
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
        assert_eq!(acked(&fx)?, vec![1, 0]);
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
        assert_eq!(acked(&fx)?, vec![1, 2]);
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());
        let checked = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(checked.lost_catalogs, Vec::<String>::new());

        Ok(())
    }

    #[tokio::test]
    async fn a_damaged_pack_is_withdrawn_even_when_its_destination_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let copy = pack_file(&fx, 1, &id)?;
        let mut damaged = fs::read(&copy)?;
        *damaged.last_mut().context("empty pack")? ^= 1;
        fs::write(copy, damaged)?;
        let dest = fx.dests.get(1).context("missing destination")?;
        fs::remove_file(crate::engine::testing::namespace_dir(dest)?.join("heads/1"))?;

        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!(
            (report.damaged, report.pack_copies.missing, report.missing),
            (1, 1, 1)
        );
        assert_eq!(fx.copies(&id)?, [true, false]);
        assert_eq!(fx.held()?, [true, false]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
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
                    .any(|trouble| trouble.contains("the destination cannot be written")),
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
        fs::remove_file(manifest_at(&fx, 1, 1)?)?;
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
        let all = Sample::<String>::KEPT * 3;
        for n in (0..all).rev() {
            sample.push(format!("{n:04}"));
        }
        assert_eq!(sample.len(), all);
        assert_eq!(sample.more(), all - Sample::<String>::KEPT);
        let first: Vec<String> = (0..Sample::<String>::KEPT)
            .map(|n| format!("{n:04}"))
            .collect();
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
        let kept_file = pending_manifest(&fx, 2)?.1;
        let target = fx.cfg.join("kept elsewhere");
        fs::rename(&kept_file, &target)?;
        std::os::unix::fs::symlink(&target, &kept_file)?;
        // Left behind by a command that settled its publication and stopped.
        fs::write(directory.join("1.1.manifest"), b"settled")?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(generations_at(&fx, 1, "heads")?, vec![1, 3]);
        assert_eq!(acked(&fx)?, vec![3, 3]);
        assert_eq!(kept_ciphertext(&fx)?, Vec::<String>::new());
        assert!(target.exists(), "what a link leads to is left as it is");

        Ok(())
    }

    /// A check writes nothing to the catalog, so it works on one that cannot
    /// be written; a repair does not.
    #[tokio::test]
    async fn a_check_reads_a_catalog_that_cannot_be_written() -> Result<()> {
        let fx = build(&[("a.txt", b"hello")], 1, false).await?;
        let unwritable = crate::engine::testing::Unwritable::new(&fx.cfg)?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.pack_copies.checked, report.missing), (1, 0));

        // The same check is all a repair does here, and it has to write.
        assert!(
            verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone()))
                .await
                .is_err()
        );
        drop(unwritable);
        Ok(())
    }

    #[tokio::test]
    async fn a_repair_updates_the_recorded_copies() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        assert_eq!(fx.copies(&id)?, vec![true, true]);
        fx.store(0)?.remove(&id)?;
        assert_eq!(
            verify(&fx.cfg, "t", None, None).await?.pack_copies.missing,
            1
        );
        assert_eq!(fx.copies(&id)?, vec![true, true]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.pack_copies.missing, report.repaired_by_copy),
            (1, 1)
        );
        assert_eq!(fx.held()?, vec![true, true]);
        Ok(())
    }

    #[tokio::test]
    async fn a_pack_lost_for_good_takes_the_seal_off_its_versions() -> Result<()> {
        let fx = setup(2).await?;
        fs::write(fx.src.join("b.txt"), b"kept")?;
        let first = run_again(&fx).await?.version;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let kept = blake3_keyed_bytes(b"kept", &fx.naming_key);
        let lost = first_pack(&fx.catalog()?, &id)?.pack;
        fx.store(0)?.remove(&id)?;
        fx.store(1)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);
        fx.catalog()?.pack_source(lost)?;
        assert_eq!(fx.holders(lost)?, Vec::<i64>::new());
        assert_eq!(fx.copies(&kept)?, vec![true, true]);
        assert_eq!(fx.held()?, vec![false, false]);

        fs::write(fx.src.join("a.txt"), b"hello world")?;
        run_again(&fx).await?;
        let ContentId::One(chunk) = id else {
            anyhow::bail!("expected one chunk for the test file");
        };
        let catalog = fx.catalog()?;
        assert!(
            catalog
                .encoding_sources(chunk, (0, 0))?
                .iter()
                .any(|location| { location.pack != lost && location.holders.len() == 2 })
        );
        assert!(
            catalog
                .version_seals(first)?
                .iter()
                .all(|seal| seal.held_at.is_some() && seal.sealed)
        );
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        Ok(())
    }

    /// A directory of objects that refuses new ones, until this is dropped. Its
    /// shards refuse too: the name of a new object can fall in one of them.
    struct Denied(Vec<PathBuf>);

    impl Denied {
        /// `None` when a privileged user can write there all the same.
        fn all(dir: &Path) -> Result<Option<Self>> {
            let mut directories = vec![dir.to_path_buf()];
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    directories.push(entry.path());
                }
            }
            let denied = Self(directories);
            for directory in &denied.0 {
                if !deny_writes(directory)? {
                    return Ok(None);
                }
            }
            Ok(Some(denied))
        }
    }

    impl Drop for Denied {
        fn drop(&mut self) {
            for directory in &self.0 {
                let _ = allow_writes(directory);
            }
        }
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
    async fn a_destination_that_is_not_admitted_keeps_its_copy() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        let dest = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let away = dest.with_extension("away");
        fs::rename(dest, &away)?;
        fs::create_dir(dest)?;
        let namespace = make_namespace(dest, &fx.catalog()?)?;
        fx.store(1)?.remove(&id)?;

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
        assert_eq!(fx.copies(&id)?, vec![true, false]);
        assert!(fs::read_dir(&namespace)?.next().is_none());

        // The disk is back: the blob is copied from it, under the same key.
        fs::remove_dir_all(dest)?;
        fs::rename(&away, dest)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.pack_copies.missing, report.repaired_by_copy),
            (0, 1)
        );
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        Ok(())
    }

    /// Makes a file or directory inaccessible. `false` means that it can be read
    /// all the same (a privileged user): there is nothing to test then.
    fn pack_file(fx: &Fixture, dest: usize, id: &ContentId) -> Result<PathBuf> {
        fx.store(dest)?.path(id)
    }

    fn use_pack_copy(fx: &Fixture, id: &ContentId, dest: i64) -> Result<()> {
        let catalog = fx.catalog()?;
        let hash = first_pack(&catalog, id)?.pack;
        let attempt = catalog.intend_pack_write(hash, dest)?;
        catalog.record_pack_copy(hash, dest, attempt)
    }

    fn deny_access(path: &Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
        Ok(if path.is_dir() {
            fs::read_dir(path).is_err()
        } else {
            fs::read(path).is_err()
        })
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
        fx.store(1)?.remove(&id)?;
        let only_copy = pack_file(&fx, 0, &id)?;
        if !deny_access(&only_copy)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&only_copy)?;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("read error for pack")),
            "{troubles:?}"
        );
        assert_eq!(fx.copies(&id)?, vec![true, false]);
        assert_eq!(fx.held()?, vec![true, false]);

        // Readable again: the other destination gets its copy from it.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.repaired_by_copy, report.unrecoverable.len()),
            (1, 0)
        );
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        Ok(())
    }

    /// A destination that cannot be looked at says nothing about its copy: the
    /// record of it stays. What another destination is seen to have lost is
    /// recorded all the same, and the blob is not sealed again meanwhile.
    #[tokio::test]
    async fn a_destination_that_cannot_be_looked_at_is_left_as_recorded() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let shard = pack_file(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }

        let checked = verify(&fx.cfg, "t", None, None).await;
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&shard)?;
        assert_eq!(checked?.troubles.len(), 1);
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot check pack")),
            "{troubles:?}"
        );
        assert_eq!(fx.copies(&id)?, vec![false, true]);
        assert_eq!(fx.held()?, vec![false, true]);
        assert!(!fx.store(0)?.exists(&id));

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
        fs::remove_file(fx.src.join("a.txt"))?;
        let mounted = fx.dests.first().ok_or_else(|| anyhow!("no dest0"))?.clone();
        let away = mounted.with_file_name("away");
        fs::rename(&mounted, &away)?;
        // What an unmounted disk leaves: its mount point, empty.
        fs::create_dir(&mounted)?;
        fx.store(1)?.remove(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(
            repaired
                .troubles
                .iter()
                .any(|trouble| trouble.contains("mount the original disk")),
            "{:?}",
            repaired.troubles
        );
        assert_eq!(fx.copies(&id)?, vec![true, false]);
        assert_eq!(fs::read_dir(&mounted)?.count(), 0);

        fs::remove_dir(&mounted)?;
        fs::rename(&away, &mounted)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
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
        let scratch = Scratch::new(&fx.cfg);
        let local = ((fx.cfg.as_path(), "t"), &scratch);
        let told = |latest: Option<i64>| {
            let (catalog, stores) = (&catalog, &stores);
            async move {
                let mut report = VerifyReport::of(1);
                let mut began = Began::of(catalog, &catalog.destinations()?)?;
                began.latest = latest;
                published_last(
                    catalog,
                    (stores, stores.iter()),
                    packs::Checks::plain(),
                    &began,
                    &mut report,
                    local,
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
        catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, dest_id)?;
        let mut report = VerifyReport::of(1);
        published_last(
            &catalog,
            (&stores, stores.iter()),
            packs::Checks::plain(),
            &began,
            &mut report,
            local,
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
        let mut report = VerifyReport::of(1);
        published_last(
            &catalog,
            (&stores, stores.iter()),
            packs::Checks::plain(),
            &began,
            &mut report,
            local,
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

    #[tokio::test]
    async fn a_repaired_copy_is_recorded_before_repair_updates_the_holdings() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let first = catalog
            .destinations()?
            .first()
            .context("no destination")?
            .id;
        let hash = first_pack(&catalog, &id)?.pack;
        catalog.record_pack_lost(hash, first)?;
        use_pack_copy(&fx, &id, first)?;
        assert_eq!(fx.copies(&id)?, vec![true, true]);
        assert_eq!(fx.held()?, vec![false, true]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 0));
        assert_eq!(fx.held()?, vec![true, true]);
        Ok(())
    }

    #[tokio::test]
    async fn a_copy_that_is_gone_stops_counting_when_it_is_seen() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let hash = first_pack(&fx.catalog()?, &id)?.pack;
        fx.store(0)?.remove(&id)?;
        assert_eq!(
            verify(&fx.cfg, "t", None, None).await?.pack_copies.missing,
            1
        );
        assert_eq!(fx.copies(&id)?, vec![true]);

        fs::remove_file(fx.src.join("a.txt"))?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.pack_copies.missing, 1);
        assert_eq!(fx.holders(hash)?, Vec::<i64>::new());
        assert_eq!(fx.held()?, vec![false]);
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_copy_does_not_gain_a_seal_when_another_holder_supplies_repair()
    -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let first = catalog
            .destinations()?
            .first()
            .context("no destination")?
            .id;
        let hash = first_pack(&catalog, &id)?.pack;
        catalog.record_pack_lost(hash, first)?;
        use_pack_copy(&fx, &id, first)?;
        fx.store(2)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        assert_eq!(fx.held()?, [false, true, true]);

        let unreadable = pack_file(&fx, 0, &id)?;
        if !deny_access(&unreadable)? {
            return Ok(());
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        let deep = deep_check(&fx).await;
        allow_writes(&unreadable)?;
        let report = report?;
        assert_eq!(report.repaired_by_copy, 1);
        assert!(
            report
                .troubles
                .iter()
                .any(|trouble| trouble.contains("read error for pack"))
        );
        assert!(!deep?.troubles.is_empty());
        assert_eq!(fx.copies(&id)?, [true, true, false]);
        assert_eq!(fx.held()?, [false, true, true]);
        assert_eq!(
            catalog
                .version_seals(1)?
                .iter()
                .map(|seal| seal.sealed)
                .collect::<Vec<_>>(),
            [false, true, true]
        );
        assert!(fx.counted_pack_paths(2)?.iter().any(|path| path.is_file()));
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        Ok(())
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_read_does_not_hold_back_the_other_packs() -> Result<()> {
        let fx = setup(2).await?;
        fs::write(fx.src.join("b.txt"), b"other pack")?;
        run_again(&fx).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let other = blake3_keyed_bytes(b"other pack", &fx.naming_key);
        fx.store(1)?.remove(&id)?;
        fx.store(1)?.remove(&other)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let unread = fx.store(0)?.path(&id)?;
        if !deny_access(&unread)? {
            return Ok(());
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        allow_writes(&unread)?;
        let report = report?;
        assert!(!report.troubles.is_empty());
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(restore_content(&fx, &other).await?, b"other pack");
        let dest = fx
            .catalog()?
            .destinations()?
            .get(1)
            .context("no destination")?
            .id;
        assert_eq!(
            fx.catalog()?.missing_chunks_page(dest, i64::MIN, 10)?.len(),
            1
        );
        assert!(!fx.store(1)?.exists(&id));
        Ok(())
    }

    #[tokio::test]
    async fn a_repair_keeps_a_pack_copy_at_a_destination_it_cannot_open() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world")], 1, true).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let hash = first_pack(&catalog, &id)?.pack;
        let bucket = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.kind == crate::storage::DestinationKind::S3)
            .context("no S3 destination")?;
        rusqlite::Connection::open(fx.cfg.join("t.db"))?.execute(
            "UPDATE Destinations SET ident = randomblob(16) WHERE dest_id = ?1",
            [bucket.id],
        )?;
        use_pack_copy(&fx, &id, bucket.id)?;
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|why| why.contains("is not in s3m's config")),
            "{:?}",
            report.troubles
        );
        assert_eq!(fx.holders(hash)?, vec![bucket.id]);
        assert!(!fx.store(0)?.exists(&id));
        Ok(())
    }

    /// A repair that fails at one destination still records what it found and
    /// what it wrote at the others.
    #[tokio::test]
    async fn a_repair_that_fails_half_way_records_what_it_did() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(1)?.remove(&id)?;
        fx.store(2)?.remove(&id)?;
        // The third destination cannot take the blob back.
        let path = fx.store(2)?.path(&id)?;
        let pack_dir = path
            .parent()
            .context("no pack shard")?
            .parent()
            .context("no pack directory")?;
        let Some(denied) = Denied::all(pack_dir)? else {
            return Ok(());
        };

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        drop(denied);
        assert_eq!(repaired?.troubles.len(), 1);
        assert_eq!(fx.copies(&id)?, vec![true, false, false]);
        assert_eq!(fx.held()?, vec![true, true, false]);
        assert!(fx.counted_pack_paths(1)?.iter().any(|path| path.is_file()));

        Ok(())
    }

    /// A directory where a blob should be is not the blob: that destination
    /// lacks it, and the others are repaired from one that holds it.
    #[tokio::test]
    async fn a_directory_in_place_of_a_pack_is_not_a_copy() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        // In the first destination a directory is where the blob was; the third
        // lost it.
        let blob = fx.store(0)?.path(&id)?;
        fs::remove_file(&blob)?;
        fs::create_dir(&blob)?;
        fx.store(2)?.remove(&id)?;

        // The first destination gets a repack alongside the directory.
        // The third destination can take the original pack.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.troubles.len(), report.repaired_by_copy), (0, 2));
        assert_eq!(fx.copies(&id)?, vec![false, true, false]);
        assert_eq!(fx.held()?, vec![true, true, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        // Removing the directory clears the conflict without another write.
        fs::remove_dir(&blob)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.pack_copies.missing, report.repaired_by_copy),
            (0, 0)
        );
        assert_eq!(fx.held()?, vec![true, true, true]);

        Ok(())
    }

    /// A destination added again has to earn a copy record again.
    /// An object with other bytes stays in place beside the replacement pack.
    #[tokio::test]
    async fn a_pack_without_a_record_is_not_counted() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        let dests: Vec<&Path> = fx.dests.iter().map(PathBuf::as_path).collect();
        let first = dests.first().copied().ok_or_else(|| anyhow!("no dest"))?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[first])?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &dests)?;

        // What is at the second destination now could be anything.
        fx.store(1)?
            .put(&id, b"not what the catalog has a key for")?;
        assert_eq!(fx.held()?, vec![true, false]);
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 1));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(
            fx.store(1)?.get(&id)?,
            b"not what the catalog has a key for"
        );
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(1)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (report.pack_copies.missing, report.repaired_by_copy),
            (0, 0)
        );
        assert_eq!(fx.held()?, vec![true, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        Ok(())
    }

    #[tokio::test]
    async fn verify_detects_missing_pack_without_repairing() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id)?;

        let report = verify(&fx.cfg, "t", None, None).await?;

        assert_eq!(report.pack_copies.missing, 1);
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        // No repair requested -> still missing.
        assert!(!store.exists(&id));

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
            label: None,
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: fx.naming_key.clone(),
            catalog_key: fx.keys.catalog_key.clone(),
            lock: fx.lock()?,
        })
        .await?;

        let id = blake3_keyed_bytes(b"only under an invalid name", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.pack_copies.missing, 1);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert_eq!(
            restore_content(&fx, &id).await?,
            b"only under an invalid name"
        );

        Ok(())
    }

    /// A check only reads: it goes through while another command holds the lock.
    #[tokio::test]
    async fn a_check_does_not_need_the_lock() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;

        let _held = fx.lock()?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.pack_copies.missing, 1);
        assert!(!fx.store(0)?.exists(&id));

        Ok(())
    }

    #[tokio::test]
    async fn a_repair_under_another_backups_lock_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;

        let other = CatalogLock::try_acquire(&fx.cfg, "other")?;
        let Err(err) = verify(&fx.cfg, "t", Some(other), Some(fx.keys.clone())).await else {
            return Err(anyhow!("a repair ran under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!fx.store(0)?.exists(&id));

        Ok(())
    }

    async fn store_unused_pack(fx: &Fixture, content: &[u8]) -> Result<(PackHash, PathBuf)> {
        use crate::engine::pack::PackBuilder;
        let catalog = fx.catalog()?;
        let mut builder = PackBuilder::new(&Scratch::new(&fx.cfg))?;
        builder.push(content, &fx.naming_key)?;
        let (pack, proposal) = builder.finish(&[catalog.public_key()?])?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("no destination")?;
        let intents = catalog.propose_pack(&proposal, &[dest.id])?;
        let [intent] = intents.as_slice() else {
            return Err(anyhow!("expected one intent"));
        };
        let ns = crate::engine::testing::namespace_dir(Path::new(&dest.target))?;
        crate::storage::store_pack(&crate::storage::local::LocalStore::new(ns), &pack).await?;
        catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        Ok((
            intent.hash,
            pack_path(Path::new(&dest.target), intent.hash)?,
        ))
    }

    #[tokio::test]
    async fn a_pack_that_no_version_needs_is_checked_and_not_owed() -> Result<()> {
        let fx = setup(2).await?;
        let contents = b"stored by a run that was stopped";
        let (pack, path) = store_unused_pack(&fx, contents).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.pack_copies.checked, 3);
        assert_eq!(report.missing, 0);

        fs::remove_file(path)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.pack_copies.missing, report.missing), (1, 0));
        assert_eq!(fx.holders(pack)?.len(), 1);
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.pack_copies.missing, report.missing), (1, 0));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert_eq!(fx.holders(pack)?, Vec::<i64>::new());
        assert_eq!(fx.held()?, vec![true, true]);

        fs::write(fx.src.join("back.txt"), contents)?;
        assert_eq!(run_again(&fx).await?.stored_packs, 1);
        let id = blake3_keyed_bytes(contents, &fx.naming_key);
        assert_eq!(fx.copies(&id)?, vec![true, true]);
        assert_eq!(restore_content(&fx, &id).await?, contents);
        Ok(())
    }

    #[tokio::test]
    async fn a_damaged_pack_that_no_version_needs_stops_counting() -> Result<()> {
        let fx = setup(2).await?;
        let (pack, path) = store_unused_pack(&fx, b"stored by a run that was stopped").await?;
        let mut bytes = fs::read(&path)?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
        fs::write(path, bytes)?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));
        let report = deep_check(&fx).await?;
        assert_eq!(
            (report.pack_copies.missing, report.damaged, report.missing),
            (1, 1, 0)
        );
        assert_eq!(fx.holders(pack)?.len(), 1);
        let report = verify_to(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Some(fx.keys.clone()),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!((report.pack_copies.missing, report.missing), (1, 0));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert_eq!(fx.holders(pack)?, Vec::<i64>::new());
        assert_eq!(fx.held()?, vec![true, true]);
        Ok(())
    }

    /// The copy a repair is about to work from changes after it was looked
    /// at: it goes away, or gets longer. What the read finds counts like what
    /// the look would have found: that copy stops counting, and the repair
    /// supplies the missing destination from a healthy copy. A missing copy
    /// can be written again. A longer copy keeps its good encoding in a new pack.
    #[test]
    fn a_copy_that_changes_after_it_was_looked_at_is_dealt_with() -> Result<()> {
        use std::time::Duration;

        for removed in [false, true] {
            stepping_runtime()?.block_on(async {
                let fx = setup(3).await?;
                let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
                let first = pack_file(&fx, 0, &id)?;
                let good = fs::read(&first)?;
                fx.store(2)?.remove(&id)?;
                fs::remove_file(fx.src.join("a.txt"))?;
                let pending = false;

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
                    report.troubles.is_empty(),
                    "removed: {removed}, {:?}",
                    report.troubles
                );
                assert_eq!(
                    (
                        report.pack_copies.missing,
                        report.damaged,
                        report.repaired_by_copy
                    ),
                    (2, usize::from(!removed), 2),
                    "removed: {removed}"
                );
                assert!(fx.counted_pack_paths(2)?.iter().any(|path| path.is_file()));
                assert_eq!(first.is_file(), !removed);
                assert_eq!(restore_content(&fx, &id).await?, b"hello world");
                assert_eq!(fx.held()?, vec![true, true, true]);

                anyhow::Ok(())
            })?;
        }

        Ok(())
    }

    #[tokio::test]
    async fn repair_reads_intact_ranges_when_every_whole_copy_fails() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let fx = setup(3).await?;
        let [a, b, _] = fx.dests.as_slice() else {
            anyhow::bail!("expected three disks");
        };
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let first = pack_file(&fx, 0, &id)?;
        let second = pack_file(&fx, 1, &id)?;
        let mut first_bytes = fs::read(&first)?;
        let mut second_bytes = fs::read(&second)?;
        *first_bytes.first_mut().context("missing salt")? ^= 1;
        *second_bytes.last_mut().context("missing encoding")? ^= 1;
        fs::write(&first, first_bytes)?;
        fs::write(&second, second_bytes)?;
        fx.store(2)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let tmp = crate::engine::testing::namespace_dir(a)?.join(".tmp");
        let permissions = fs::metadata(&tmp)?.permissions();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o500))?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await;
        fs::set_permissions(&tmp, permissions)?;
        let report = report?;
        assert_eq!((report.damaged, report.repaired_by_copy), (2, 1));
        assert_eq!(fx.held()?, [false, false, true]);

        fs::rename(a, fx.tmp.path().join("offline-a"))?;
        fs::rename(b, fx.tmp.path().join("offline-b"))?;
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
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
            fx.store(0)?.remove(&id)?;
            let missing = pack_file(&fx, 0, &id)?;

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
            assert!(fx.counted_pack_paths(0)?.iter().any(|path| path.is_file()));
            fx.lock()?;

            Ok(())
        })
    }

    /// A repair that writes a blob to two destinations has one copy on record
    /// while it is still writing the other: stopped there, it loses nothing of
    /// what it did.
    #[test]
    fn a_copy_is_on_record_while_the_next_one_is_written() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, held_at};
        use std::time::Duration;

        stepping_runtime()?.block_on(async {
            let fx = setup(3).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            fx.store(1)?.remove(&id)?;
            fx.store(2)?.remove(&id)?;
            let last = pack_file(&fx, 2, &id)?;
            let destinations = fx.catalog()?.destinations()?;
            let second = destinations.get(1).context("second destination")?.id;
            let third = destinations.get(2).context("third destination")?.id;

            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let hooks = held_at(third, &gate);
            let mut stepper = Stepper::hold().await?;
            let (cfg, keys, lock) = (fx.cfg.clone(), fx.keys.clone(), fx.lock()?);
            let repair = tokio::spawn(HOOKS.scope(hooks, async move {
                verify(&cfg, "t", Some(lock), Some(keys)).await
            }));

            // One blocking call of the repair at a time: first both copies are
            // found gone, then the second destination has its copy on record
            // while the write at the third is held.
            let mut both_gone = false;
            // A count, not a clock: a step is slow when many tests share the process.
            let mut steps = 0;
            loop {
                stepper.step().await?;
                if repair.is_finished() {
                    return Err(anyhow!(
                        "the repair ended before its first copy was on record"
                    ));
                }
                steps += 1;
                anyhow::ensure!(steps < 1000, "the first copy waited for the held write");
                let catalog = fx.catalog()?;
                let second_copies = catalog.packs_page(second, i64::MIN, 1000)?;
                let third_copies = catalog.packs_page(third, i64::MIN, 1000)?;
                if second_copies.is_empty() && third_copies.is_empty() {
                    both_gone = true;
                } else if both_gone && !second_copies.is_empty() {
                    // On record, and the last destination is yet to get its blob.
                    assert!(third_copies.is_empty());
                    assert!(!last.exists());
                    break;
                }
            }

            gate.add_permits(1);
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
        catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, second)?;
        use_pack_copy(&fx, &id, second)?;
        assert_eq!(fx.held()?, vec![true, false, true]);
        // Since then that blob went, and its place cannot be looked at; the
        // third destination lost its blob too.
        fx.store(1)?.remove(&id)?;
        fx.store(2)?.remove(&id)?;
        let shard = pack_file(&fx, 1, &id)?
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
    async fn a_file_in_place_of_the_pack_directory_means_the_pack_is_gone() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let shard = pack_file(&fx, 0, &id)?
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow!("no pack directory"))?
            .to_path_buf();
        fs::remove_dir_all(&shard)?;
        fs::write(&shard, b"not a directory")?;
        fx.store(1)?.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(
            (
                report.pack_copies.missing,
                report.repaired_by_reseal,
                report.troubles.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(fx.copies(&id)?, vec![false, true]);
        assert_eq!(fx.held()?, vec![false, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        Ok(())
    }

    #[tokio::test]
    async fn repair_copies_from_healthy_destination() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let broken = fx.store(0)?;
        let healthy = fx.store(1)?;
        broken.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.pack_copies.missing, 1);
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Copied back, and both copies are byte-identical (same key preserved).
        assert!(fx.counted_pack_paths(0)?.iter().any(|path| path.is_file()));
        assert!(healthy.exists(&id));

        // Still decrypts with the original (unchanged) catalog key.
        let plaintext = restore_content(&fx, &id).await?;
        assert_eq!(plaintext, b"hello world");

        Ok(())
    }

    #[tokio::test]
    async fn repair_reseals_when_gone_everywhere() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        for dest in 0..fx.dests.len() {
            fx.store(dest)?.remove(&id)?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 2);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Re-sealed into every destination; the new (updated) key decrypts it.
        for dest in 0..fx.dests.len() {
            let store = fx.store(dest)?;
            assert!(store.exists(&id));
            let plaintext = restore_content(&fx, &id).await?;
            assert_eq!(plaintext, b"hello world");
        }

        Ok(())
    }

    #[tokio::test]
    async fn unrecoverable_when_source_and_all_copies_gone() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id)?;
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
        fx.store(0)?.remove(&id)?;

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
        fx.store(0)?.remove(&id)?;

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
        fx.store(0)?.remove(&id)?;
        let missing = fx.cfg.join("missing");

        let checked = verify_to(&fx.cfg, "t", None, None, Depth::Size, Some(&missing)).await?;
        assert_eq!(checked.pack_copies.missing, 1);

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
        assert!(!fx.store(0)?.exists(&id));

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);

        Ok(())
    }

    #[tokio::test]
    async fn verify_passes_when_all_packs_present() -> Result<()> {
        let fx = setup(2).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.destinations, 2);
        Ok(())
    }

    /// Deduplicated content has several source paths; losing one must not make the
    /// blob unrecoverable as long as a duplicate source survives.
    #[tokio::test]
    async fn reseal_uses_a_surviving_duplicate_source() -> Result<()> {
        let fx = build(&[("dup1.txt", b"same"), ("dup2.txt", b"same")], 1, false).await?;
        let id = blake3_keyed_bytes(b"same", &fx.naming_key);

        // One blob for both files; remove it and delete only the first source.
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("dup1.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert!(fx.store(0)?.exists(&id));
        Ok(())
    }

    /// Verify must flag only the blobs that are actually gone, not every blob.
    #[tokio::test]
    async fn verify_reports_only_the_missing_pack() -> Result<()> {
        let fx = build(&[("a.txt", b"alpha")], 1, false).await?;
        fs::write(fx.src.join("b.txt"), b"beta")?;
        run_again(&fx).await?;
        let gone = blake3_keyed_bytes(b"alpha", &fx.naming_key);
        fx.store(0)?.remove(&gone)?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.pack_copies.checked, 2);
        assert_eq!(report.pack_copies.missing, 1);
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

    /// A pack that is too large to be kept in memory is checked, copied from a
    /// destination and sealed again from its source like any other, by way of
    /// the scratch directory, and nothing of it is left there.
    #[tokio::test]
    async fn a_long_pack_is_checked_copied_and_sealed_again() -> Result<()> {
        use crate::storage::spool::SPOOL_MEMORY;
        use rand::Rng;

        // It does not compress, so its blob is longer than what memory keeps.
        let mut content = vec![0_u8; SPOOL_MEMORY + 300_000];
        rand::rng().fill_bytes(&mut content);
        let fx = build(&[("long.bin", &content)], 2, false).await?;
        let id = blake3_keyed_bytes(&content, &fx.naming_key);
        let whole = fx.store(1)?.get(&id)?;
        assert!(whole.len() > SPOOL_MEMORY);
        let scratch_is_empty = || -> Result<bool> {
            Ok(fs::read_dir(&fx.cfg)?
                .filter_map(std::result::Result::ok)
                .all(|entry| !entry.file_name().to_string_lossy().contains("spool")))
        };

        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);

        // One bit, far into the blob: found by reading it, and left as it is.
        // Moved away, the copy is written again from the other destination.
        let mut damaged = whole.clone();
        if let Some(byte) = damaged.get_mut(SPOOL_MEMORY) {
            *byte ^= 1;
        }
        fx.store(0)?.put(&id, &damaged)?;
        let report = deep_check(&fx).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert!(fx.counted_pack_paths(0)?.iter().any(|path| path.is_file()));
        assert!(scratch_is_empty()?);

        // Gone everywhere: sealed again from the source, under a new key.
        for dest in 0..2 {
            for path in fx.counted_pack_paths(dest)? {
                fs::remove_file(path)?;
            }
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.keys.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 2));
        let sealed_again = fs::read(fx.counted_pack_paths(0)?.first().context("new pack")?)?;
        assert_ne!(sealed_again, whole);
        assert_eq!(
            fs::read(fx.counted_pack_paths(1)?.first().context("new pack")?)?,
            sealed_again
        );
        assert_eq!(restore_content(&fx, &id).await?, content);
        assert_eq!(deep_check(&fx).await?.pack_copies.missing, 0);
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
        let fx = build(&[], dest_count, false).await?;
        for (name, bytes) in files {
            fs::write(fx.src.join(name), bytes)?;
            run_again(&fx).await?;
        }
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
                store.remove(id)?;
                removed += 1;
            }
        }

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.pack_copies.checked, 12);
        assert_eq!(report.pack_copies.missing, removed);
        Ok(())
    }

    /// All blobs and all sources gone: every id is unrecoverable, collected from
    /// the out-of-order fan-out and returned sorted (deterministic output).
    #[tokio::test]
    async fn repair_collects_all_unrecoverable_sorted() -> Result<()> {
        let (fx, ids) = build_many(8, 1).await?;
        let store = fx.store(0)?;

        for id in &ids {
            store.remove(id)?;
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
