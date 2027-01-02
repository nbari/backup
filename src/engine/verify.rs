//! By default, check the size of every recorded pack copy and count the
//! chunks owed to each destination. Read a pack with a reported size mismatch
//! before calling it damaged. A check reads catalog pages without the backup
//! lock.
//!
//! Check the head that each destination's floor names, its manifest and the
//! pieces `CatalogObjects` records for its generation. With `--deep`, read and
//! hash these objects and every recorded pack copy in full, including pack
//! copies that no version uses. With `--part`, only the selected packs get
//! full reads; all others get the usual size check.
//!
//! With `--repair`, hold the backup lock, admit every destination as a run
//! does, reconcile pending writes, record confirmed losses of copies, and
//! supply missing chunks for current and older versions. A pack can be
//! copied or taken onto the record only after a whole read confirms its
//! digest. Repair can also reseal from source, and publishes the catalog
//! when a destination is owed one, sealing every piece anew where part of
//! the catalog published there is lost. Any destination refused fails the
//! repair, after every other destination was repaired and told.
//!
//! Files whose loss a person accepted (`LostChunks`) are listed with every
//! kept version that misses them: never told as complete.

use crate::{
    db::sqlite::{Destination, SqliteCatalog, format1::SessionSealer},
    engine::{
        destination,
        format1::{self, PublicationStatus},
        lock::CatalogLock,
        progress::Progress,
        run::scan_worker_count,
        scratch as work_scratch,
        seal::{SealKeys, Sealing},
        write::{Place, Recorder, reconcile_writes},
    },
    storage::{DestinationKind, Namespace, Store, spool::Scratch},
    utils::format::escaped_text,
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

mod heads;
mod packs;
mod part;
mod protection;
mod published;
mod search;
pub(crate) use packs::look as look_at_pack;
pub(crate) use search::search_unlocked;
pub use search::{Finding, LossSearch, SearchedSite, search_missing};

pub use heads::{HeadReport, HeadState, WriterFile};
pub use part::VerifyPart;
pub use protection::{Found, Protected, ProtectionReport, protection};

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
    /// The destinations (of a check) where this catalog, recovered, has
    /// published nothing since, while the newest head there is the one the
    /// recovery adopted, in words.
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
    /// The destinations where a repair asked the next publication to seal
    /// every piece anew, in words.
    pub republish_requested: Vec<String>,
    /// What a repair's publication observed and told without failing (a
    /// head of another line, an older head it stopped inspecting), in words.
    pub publication_notices: Vec<String>,
    /// For each kept version, the names that use a chunk whose loss a person
    /// accepted: a restore of that version cannot make them.
    pub given_up: Vec<(i64, Sample<PathBuf>)>,
    /// Local prune decisions, not accepted file losses.
    pub given_up_heads: Vec<String>,
    /// How the heads were authenticated by a check.
    pub writer_file: WriterFile,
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
    /// The work is done and all of it is in the report, also why a
    /// destination was refused: the error of such a repair adds nothing.
    pub(crate) told: bool,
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
            publication_notices: Vec::new(),
            given_up: Vec::new(),
            given_up_heads: Vec::new(),
            writer_file: WriterFile::default(),
            troubles: Sample::default(),
            unqueued_pack_reads: 0,
            scratch_warnings: Vec::new(),
            probe_warnings: Vec::new(),
            heads: Vec::new(),
            started: false,
            told: false,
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
/// A repair writes, so it is given the lock it works under, and takes the
/// writer of the catalog from its writer file: it re-seals from source (it
/// verifies the source still matches the content id) and publishes. Each step
/// that puts a pack in place holds a share of the lock until the pack is
/// there, so the lock is not free while something of the repair still
/// writes, also when the caller stops waiting for the report.
///
/// # Errors
/// Returns an error if the backup is missing, the lock is not this backup's, a
/// destination/catalog op fails, or a repair finds a destination refused.
pub async fn verify(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
) -> Result<VerifyReport> {
    verify_to(config_dir, name, repair, Depth::Size, None).await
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
/// Returns an error if the backup is missing, the lock is not this backup's, a
/// destination/catalog op fails, or a repair finds a destination refused.
pub async fn verify_to(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
    depth: Depth,
    temp_dir: Option<&Path>,
) -> Result<VerifyReport> {
    verify_reporting(
        config_dir,
        name,
        repair,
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
    /// Filled also where the work stops with an error.
    pub report: Option<&'a mut VerifyReport>,
}

pub(crate) async fn verify_reporting(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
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
            Err(err) if result.is_ok() || report.told => {
                report.stop_reason = "Recorded version seals could not be read";
                report.told = false;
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
    report.begin(&configured, pack_checks.details);
    let (stores, refused) =
        stores_for(catalog, &configured, lock.as_ref(), outage_warning, report).await?;
    report.destinations = stores.len() + refused.len();
    let rejected = refused.iter().filter(|refusal| refusal.admission).count();
    // A destination refused for writes whose marker was read is still looked
    // at by a repair, read only: a copy found gone or damaged there is taken
    // off the record all the same.
    let identified = Refusal::split(refused, report);
    heads::check(repair, catalog, &stores, report).await?;
    report_given_up(catalog, report)?;
    let Some(lock) = lock else {
        return check_destinations(catalog, &configured, &stores, pack_checks, report).await;
    };
    let recorder = Recorder::new(catalog.clone(), lock.clone());
    // A repair looks at the published catalogs first, so that it publishes
    // afresh where part of one is lost; nothing else writes meanwhile.
    let mut published = published::check_published(
        catalog,
        &catalog.published_floors()?,
        stores.iter().chain(&identified),
        pack_checks,
    )
    .await?;
    // In the report before the catalog is written, which can fail.
    report
        .troubles
        .merge(std::mem::take(&mut published.troubles));
    report.catalog_checks(std::mem::take(&mut published.checks));
    report.republish_requested = ask_fresh(catalog, &lock, &published).await?;
    let reconciled = ready_stores(&recorder, &stores, &scratch, config_dir, report).await?;
    let mut unresolved = unreconciled(reconciled, report);
    let (sealing, sessions) = {
        let writer = catalog.format1_writer(&lock)?;
        let sealing = Sealing {
            keys: SealKeys::new(writer.credential()?.backup_keys())?,
            scratch: scratch.clone(),
        };
        (
            sealing,
            writer.session_sealer(&lock, jiff::Timestamp::now().as_second())?,
        )
    };
    let repairing = Repair {
        catalog,
        recorder: &recorder,
        sealing,
        sessions,
        scratch: &scratch,
    };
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
    hold_checked(lock.clone(), catalog.clone(), &stores, &unresolved).await?;
    // A destination that refuses fails the repair after everything is told.
    let refused = publish(catalog, &lock, &stores, pack_checks, published.lost, report).await?;
    report.stop_reason = "Repair could not read back what it recorded";
    report.heads = heads::admitted(catalog, &configured, &stores)?;
    // What was given up may have changed: a copy found again takes the row
    // away only when a publication records it, which repair just made.
    report_given_up(catalog, report)?;
    report.told = true;
    if let Some(refused) = refused {
        report.stop_reason =
            "Repair could not publish the catalog at a destination that refused it";
        return Err(refused);
    }
    // Every other destination was repaired and told first.
    if rejected > 0 {
        report.stop_reason = "Repair refused a destination";
        anyhow::bail!(
            "{rejected} destination(s) were refused, nothing was written there (told above)"
        );
    }
    Ok(())
}

/// Ask the next publication at each destination where part of the catalog
/// published there is gone or damaged, or its manifest is not on record, to
/// seal every piece anew: otherwise it would name the lost pieces again.
/// Until then no version is sealed there. Where the head itself is gone no
/// publication goes there until that is settled, as admission refuses it as
/// rolled back, and nothing was promised of the next one.
async fn ask_fresh(
    catalog: &SqliteCatalog,
    lock: &Arc<CatalogLock>,
    published: &published::Published,
) -> Result<Vec<String>> {
    let mut asked = Vec::new();
    let names = catalog.destinations()?;
    let fresh = published
        .lost
        .iter()
        .map(|lost| (lost.dest_id, lost.head))
        .chain(
            published
                .unrecorded
                .iter()
                .map(|(dest_id, _)| (*dest_id, false)),
        );
    for (dest_id, head) in fresh {
        let lock = lock.clone();
        let catalog = catalog.clone();
        tokio::task::spawn_blocking(move || catalog.format1_writer(&lock)?.require_fresh(dest_id))
            .await??;
        if head {
            continue;
        }
        let name = names.iter().find(|dest| dest.id == dest_id).map_or_else(
            || format!("destination {dest_id}"),
            Destination::display_label,
        );
        asked.push(format!(
            "{name}: the next publication there seals every piece anew"
        ));
    }
    Ok(asked)
}

/// Publish what a repair changed, and what a destination is owed of earlier
/// work, with every admitted destination; the refusal of one is given back,
/// to fail the repair after everything is told, and one away or not answering is a trouble. A
/// catalog that was `lost` at a destination is republished there if a newer
/// publication was acknowledged there since, and still lost otherwise.
async fn publish(
    catalog: &SqliteCatalog,
    lock: &Arc<CatalogLock>,
    stores: &[Dest],
    checks: packs::Checks<'_>,
    lost: Vec<published::Lost>,
    report: &mut VerifyReport,
) -> Result<Option<anyhow::Error>> {
    let ids: Vec<i64> = stores.iter().map(|dest| dest.id).collect();
    let pending = ids
        .iter()
        .map(|id| catalog.has_pending_publication(*id))
        .collect::<Result<Vec<_>>>()?;
    if catalog.owed_publication(&ids)?.is_empty() && !pending.contains(&true) && lost.is_empty() {
        return Ok(None);
    }
    if let Some(progress) = checks.progress {
        progress.show(crate::engine::progress::Phase::Publish);
    }
    report.stop_reason = "Repair could not finish publishing the catalog";
    let outcome = format1::publish(catalog, lock.clone(), false).await;
    if let Some(progress) = checks.progress {
        progress.show(crate::engine::progress::Phase::Idle);
    }
    let outcome = outcome?;
    let names = catalog.destinations()?;
    let name = |id: i64| {
        names
            .iter()
            .find(|dest| dest.id == id)
            .map_or_else(|| format!("destination {id}"), Destination::display_label)
    };
    for (id, notice) in &outcome.notices {
        report
            .publication_notices
            .push(format!("{}: {}", name(*id), escaped_text(notice)));
    }
    let floors = catalog.published_floors()?;
    for (id, status) in &outcome.destinations {
        let trouble = match status {
            PublicationStatus::Acknowledged { generation, .. } => {
                if let Some(site) = report.site(*id) {
                    site.catalog.republished = Some(false);
                    if site
                        .catalog
                        .credited_generation
                        .is_some_and(|before| generation.get() > before)
                    {
                        site.catalog.reason = None;
                    }
                }
                continue;
            }
            PublicationStatus::Away => {
                format!("{}: away; the catalog was not published there", name(*id))
            }
            PublicationStatus::Pending(why) => format!(
                "{}: the catalog publication there did not finish: {}",
                name(*id),
                escaped_text(why)
            ),
            PublicationStatus::Refused(why) => format!(
                "{}: the catalog publication there was refused: {}",
                name(*id),
                escaped_text(why)
            ),
        };
        if let Some(site) = report.site(*id) {
            site.reason
                .get_or_insert("Catalog publication did not finish");
        }
        report.troubles.push(trouble);
    }
    // A newer acknowledged publication puts the lost generation right.
    for lost in lost {
        let replaced = floors.iter().any(|floor| {
            floor.dest_id == lost.dest_id
                && floor.credited
                && floor.generation.get() > lost.generation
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
    Ok(outcome.ensure_not_refused().err())
}

/// The names of each kept version that use a chunk whose loss a person
/// accepted (`LostChunks`): what a restore of it cannot make, though it
/// still tries every place.
fn report_given_up(catalog: &SqliteCatalog, report: &mut VerifyReport) -> Result<()> {
    report.given_up = catalog.given_up()?;
    Ok(())
}

async fn check_destinations(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    stores: &[Dest],
    checks: packs::Checks<'_>,
    report: &mut VerifyReport,
) -> Result<()> {
    let began = Began::of(catalog, configured)?;
    report.latest_version = began.latest;
    packs::check(catalog, checks, stores, report).await?;
    // Compare the published catalogs and the latest version after the pack
    // checks.
    published::published_last(catalog, stores, checks, report).await?;
    tell_removals(catalog, report)?;
    tell_changes(catalog, &began, report)
}

/// The destinations, there or away, whose newest catalog is from before a
/// recipient was removed: a publication is owed there. Whether it opens for
/// them is not known. Somebody added and removed while a disk was away never
/// had access there.
fn tell_removals(catalog: &SqliteCatalog, report: &mut VerifyReport) -> Result<()> {
    let owed = catalog.before_removal()?;
    for dest in catalog.destinations()? {
        if !owed.contains(&dest.id) {
            continue;
        }
        if let Some(site) = report.site(dest.id) {
            site.catalog.gap.get_or_insert("before_removal");
        }
        report.troubles.push(format!(
            "{}: the newest catalog there is from before a recipient was removed, and may \
             still open for them: run the backup, or `backup verify --repair`, with it in reach",
            dest.display_label()
        ));
    }
    Ok(())
}

/// What a check tells of the catalog changing under it. What it found of the
/// contents is of the catalog as it `began`: a version that a run completed
/// after that may have content the check did not get to, a copy that a
/// repair recorded lost meanwhile may be one the check found in place, and a
/// destination added or replaced meanwhile was not looked at. Nothing it
/// says stands for those, and it says so.
fn tell_changes(catalog: &SqliteCatalog, began: &Began, report: &mut VerifyReport) -> Result<()> {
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

fn unreconciled(reconciled: Vec<(i64, String)>, report: &mut VerifyReport) -> HashSet<i64> {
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
/// alone writes there. A check admits none.
async fn stores_for(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    lock: Option<&Arc<CatalogLock>>,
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
    let Some(lock) = lock else {
        return Ok((stores, unopened));
    };
    let (admitted, mut refused) = admit_stores(catalog, configured, stores, lock).await;
    lock.outage_warning.get_or_init(|| outage_warning);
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
}

impl DestinationCheck {
    fn note_refusal(&mut self, refusal: &Refusal) {
        self.refused = true;
        self.unavailable = refusal.unavailable;
        self.reason = Some(refusal.reason);
    }
}

/// Make the admitted `stores` ready for a repair: what a run or a repair that
/// was stopped left of its writes is reconciled there. Gives, by destination,
/// which writes could not be told.
async fn ready_stores(
    recorder: &Recorder,
    stores: &[Dest],
    scratch: &Scratch,
    config_dir: &Path,
    report: &mut VerifyReport,
) -> Result<Vec<(i64, String)>> {
    report.scratch_warnings = work_scratch::existing_warnings(config_dir, scratch.directory());
    report.probe_warnings.extend(
        stores
            .iter()
            .filter_map(|at| destination::probe_warning(&at.store)),
    );
    let places: Vec<Place<'_>> = stores
        .iter()
        .map(|dest| Place {
            dest_id: dest.id,
            name: &dest.name,
            store: &dest.store,
        })
        .collect();
    let mut conflicts = Sample::default();
    let reconciled = reconcile_writes(
        recorder,
        &places,
        scratch,
        Some(&mut |why| conflicts.push(why)),
    )
    .await?;
    report.troubles.merge(conflicts);
    Ok(reconciled)
}

/// A store for each destination at a place, and why each one whose store
/// cannot be opened (an S3 host that does not resolve) is not looked at: it
/// fails the check, it is not skipped. A detached destination has neither.
///
/// # Errors
/// Returns an error if the catalog's backup ID cannot be read.
fn usable_stores(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    lock: Option<&Arc<CatalogLock>>,
) -> Result<(Vec<Dest>, Vec<Refusal>)> {
    let mut stores = Vec::new();
    let mut unopened = Vec::new();
    let namespace = Namespace::format1(&catalog.backup_id()?);
    let owner = rustix::fs::stat(catalog.db_path())?.st_uid;
    for destination in configured {
        // What is at an S3 destination that was never enrolled is not known
        // to be the backup's: it is not looked at, not even by a check.
        if destination.kind == crate::storage::DestinationKind::S3 && destination.ident.is_none() {
            unopened.push(Refusal {
                id: destination.id,
                unavailable: true,
                admission: false,
                identified: None,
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
                    unavailable: true,
                    admission: false,
                    identified: None,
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
        });
    }
    Ok((stores, unopened))
}

/// The stores of the destinations that are admitted for writes, as a run
/// admits them ([`destination::admit`]: marker on record, newest head not
/// behind the floor, retention and create-only writes checked), each held to
/// the namespace it was admitted in, and why each of the others was refused.
async fn admit_stores(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    stores: Vec<Dest>,
    lock: &Arc<CatalogLock>,
) -> (Vec<Dest>, Vec<Refusal>) {
    let (mut admitted, mut refused) = (Vec::new(), Vec::new());
    for dest in stores {
        let Some(destination) = configured.iter().find(|known| known.id == dest.id) else {
            continue;
        };
        match destination::admit(catalog, lock.clone(), destination).await {
            Ok(found) => admitted.push(Dest {
                store: found.store,
                ..dest
            }),
            Err(err) => {
                let unavailable = crate::storage::not_mounted(&err);
                let id = dest.id;
                refused.push(Refusal {
                    id,
                    unavailable,
                    admission: !unavailable,
                    reason: destination::admission_reason(&err),
                    why: format!("{err:#}; the destination cannot be written"),
                    identified: destination::identified_store(&err)
                        .map(|store| Dest { store, ..dest }),
                });
            }
        }
    }
    (admitted, refused)
}

/// A destination that a command did not open or a repair refused.
struct Refusal {
    id: i64,
    reason: &'static str,
    unavailable: bool,
    /// Admission refused it (not a store that could not be opened, nor a
    /// disk that is away): a repair fails for it.
    admission: bool,
    /// Why, in words.
    why: String,
    /// When its marker was read: the destination, its store held to the
    /// namespace in which the marker was found.
    identified: Option<Dest>,
}

impl Refusal {
    /// Tell why each was refused, and give the stores whose markers were read.
    fn split(refused: Vec<Self>, report: &mut VerifyReport) -> Vec<Dest> {
        let mut identified = Vec::new();
        for refusal in refused {
            report.troubles.push(refusal.why);
            identified.extend(refusal.identified);
        }
        identified
    }
}

/// A destination that can be checked.
struct Dest {
    id: i64,
    name: String,
    store: Store,
    /// The identity in its marker.
    ident: Option<[u8; 16]>,
}

impl Dest {
    fn display_name(&self) -> String {
        crate::utils::format::escaped_text(&self.name)
    }
}

/// What a repair works with.
#[derive(Clone)]
struct Repair<'a> {
    catalog: &'a SqliteCatalog,
    /// Records the writes and the copies they make.
    recorder: &'a Recorder,
    /// The keys that name chunks and contents, to re-seal from source.
    sealing: Sealing,
    /// The session that gives the keys of the packs a repair seals.
    sessions: Arc<SessionSealer>,
    /// Where a pack that is passed on is kept meanwhile.
    scratch: &'a Scratch,
}

/// How many times a check looks at the publications when the floors change
/// while it looks.
const PUBLISHED_TRIES: usize = 3;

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

#[cfg(test)]
mod tests {
    mod continuity;
    mod heads;
    mod publication;
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created as create},
            run::{IgnoreRules, RunBackupRequest, run},
            testing::{Stepper, TempRoot, first_pack, make_namespace, pack_path, stepping_runtime},
        },
        format1::text::KeyFile,
        storage::PackHash,
        utils::hash::{ContentId, blake3_keyed_bytes},
    };
    use anyhow::{Context, anyhow};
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

    struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        /// The 24 words `new` showed.
        words: String,
        /// The keys that name chunks and contents, from the writer file.
        keys: Arc<SealKeys>,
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
        let words = created.recovery_phrase.clone();
        let keys = seal_keys(&cfg)?;

        before_run(&cfg)?;
        let ran = run(RunBackupRequest {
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
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await;
        if with_s3 {
            // The disk is supplied all the same.
            let why = ran.err().context("a refused destination fails the run")?;
            anyhow::ensure!(format!("{why:#}").contains("never enrolled"), "{why:#}");
        } else {
            ran?;
        }

        Ok(Fixture {
            tmp,
            cfg,
            src,
            dests,
            words,
            keys,
        })
    }

    /// The keys that name the chunks and contents of the backup in `cfg`,
    /// from its writer file.
    fn seal_keys(cfg: &Path) -> Result<Arc<SealKeys>> {
        SealKeys::new(
            KeyFile::load(&cfg.join("t.writer"))?
                .current()
                .backup_keys(),
        )
    }

    /// The heads at the disk `dest`, oldest first, with their generations.
    fn heads(dest: &Path) -> Result<Vec<(u64, PathBuf)>> {
        let mut found = Vec::new();
        for directory in fs::read_dir(crate::engine::testing::namespace_dir(dest)?.join("heads"))? {
            for head in fs::read_dir(directory?.path())? {
                let path = head?.path();
                let generation = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("a head name")?
                    .parse::<u64>()?;
                found.push((generation, path));
            }
        }
        found.sort();
        Ok(found)
    }

    /// The newest head at the disk `dest`.
    fn newest(dest: &Path) -> Result<(u64, PathBuf)> {
        heads(dest)?.pop().context("no head")
    }

    /// Write `bytes` at `path`, in the place of what is there.
    fn put(path: &Path, bytes: &[u8]) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            fs::remove_file(path)?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    /// The disks are removed and added again, the first with the packs it
    /// had, the other emptied: nothing is counted anywhere. A repair takes the
    /// packs found in place onto the record after reading them whole, copies
    /// them to the other disk, and seals nothing anew.
    #[tokio::test]
    async fn a_destination_added_again_keeps_its_packs_after_repair() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let pack = fx.store(0)?.get(&id)?;
        add_every_destination_again(&fx, &id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.from_unrecorded, report.repaired_by_reseal), (2, 0));
        assert_eq!(fx.store(0)?.get(&id)?, pack);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);
        Ok(())
    }

    /// A copy found damaged at a destination that admission refuses (its head
    /// is gone, so it looks rolled back) is taken off the record all the same:
    /// its marker was read, so the repair checks it, read only, and writes
    /// nothing there. The repair fails for the refusal, after the rest, and the
    /// content is restored from the other destination.
    #[tokio::test]
    async fn a_damaged_pack_is_withdrawn_even_when_its_destination_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let copy = pack_file(&fx, 1, &id)?;
        let mut damaged = fs::read(&copy)?;
        *damaged.last_mut().context("empty pack")? ^= 1;
        fs::write(&copy, &damaged)?;
        let dest = fx.dests.get(1).context("missing destination")?;
        fs::remove_file(newest(dest)?.1)?;

        let repaired = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Bytes, None).await;
        assert!(repaired.is_err(), "a refused destination fails the repair");
        assert_eq!(fs::read(&copy)?, damaged, "nothing is written there");
        assert_eq!(fx.copies(&id)?, [true, false]);
        assert_eq!(fx.held()?, [true, false]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        Ok(())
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

        /// Where the body of the pack holding `id` ends and its padding
        /// begins.
        fn body_end(&self, id: &ContentId) -> Result<usize> {
            let body: i64 = rusqlite::Connection::open(self.catalog.db_path())?.query_row(
                "SELECT body_len FROM Packs WHERE hash = ?1",
                [first_pack(&self.catalog, id)?.pack.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            Ok(usize::try_from(body)?)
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
            crate::engine::recipients::parse_phrase(&fx.words)?,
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

    /// Change one bit of the last chunk encoding of a stored pack where it
    /// lies: the size stays, and that encoding no longer opens (a bit of the
    /// padding after it would change only the stored object).
    fn flip_a_bit(store: &PackFiles<'_>, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id)?;
        let last = store
            .body_end(id)?
            .checked_sub(1)
            .context("an empty pack body")?;
        *bytes
            .get_mut(last)
            .context("a pack shorter than its body")? ^= 1;
        store.put(id, &bytes)
    }

    /// Cut a stored pack short inside its last chunk encoding.
    fn cut_short(store: &PackFiles<'_>, id: &ContentId) -> Result<()> {
        let mut bytes = store.get(id)?;
        bytes.truncate(
            store
                .body_end(id)?
                .checked_sub(1)
                .context("an empty pack body")?,
        );
        store.put(id, &bytes)
    }

    /// A check as `verify --deep` runs it: every copy is read. It is given no
    /// lock and no writer file, so it needs no secret.
    async fn deep_check(fx: &Fixture) -> Result<VerifyReport> {
        verify_to(&fx.cfg, "t", None, Depth::Bytes, None).await
    }

    #[tokio::test]
    async fn issue_70_deep_verify_counts_pack_copies_not_deduplicated_names() -> Result<()> {
        use crate::engine::progress::Count;
        let data = b"two names, one pack";
        let fx = build(&[("a", data), ("b", data)], 1, false).await?;
        let id = blake3_keyed_bytes(data, &fx.keys);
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
        let damaged = blake3_keyed_bytes(b"hello world", &fx.keys);
        let missing = blake3_keyed_bytes(b"a separate pack", &fx.keys);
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
        let gone = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(1)?.remove(&gone)?;
        verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        let whole = fx.store(1)?.get(&id)?;
        cut_short(&fx.store(0)?, &id)?;
        let uploaded = true;

        let report = verify(&fx.cfg, "t", None).await?;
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

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert!(report.troubles.is_empty());
        assert_ne!(fx.store(0)?.get(&id)?, whole);
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
        assert!(report.troubles.is_empty());
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");
        assert_eq!(fx.held()?, vec![true, true]);

        let report = deep_check(&fx).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));

        Ok(())
    }

    /// A copy whose bytes changed and whose size did not is found by reading
    /// it: by `--deep`, which needs no words, and not by a check that only
    /// looks. A deep repair stops counting it and leaves it as it is; once it
    /// is moved away, a repair writes the blob again.
    #[tokio::test]
    async fn a_copy_with_other_bytes_is_found_by_reading_it() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        let whole = fx.store(1)?.get(&id)?;
        flip_a_bit(&fx.store(0)?, &id)?;
        let uploaded = true;

        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));

        let report = deep_check(&fx).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(fx.copies(&id)?, vec![uploaded, uploaded]);
        assert_ne!(fx.store(0)?.get(&id)?, whole);

        let report = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Bytes, None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(report.repaired_by_copy, 1);
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_ne!(fx.store(0)?.get(&id)?, whole);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", None).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let old = fx.store(0)?.path(&id)?;
        flip_a_bit(&fx.store(0)?, &id)?;
        let damaged = fs::read(&old)?;
        fx.store(1)?.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
            let id = blake3_keyed_bytes(b"hello world", &fx.keys);
            if cut {
                cut_short(&fx.store(0)?, &id)?;
            } else {
                flip_a_bit(&fx.store(0)?, &id)?;
            }
            fx.store(1)?.remove(&id)?;
            fs::remove_file(fx.src.join("a.txt"))?;

            let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

        assert_eq!(report.missing, 0);
        assert_eq!((report.pack_copies.missing, report.damaged), (1, 1));
        assert_eq!(report.from_unrecorded, 2);
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (2, 0));
        assert_eq!(fx.store(1)?.get(&id)?, good);
        assert_ne!(fx.store(0)?.get(&id)?, good);
        assert_eq!(fx.copies(&id)?, vec![false, false]);
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
        allow_writes(shard)?;
        let report = repaired?;
        assert!(fx.store(1)?.catalog.content_manifest(&id).is_ok());
        assert!(
            matches!(report.troubles.as_slice(), [trouble] if trouble.contains("cannot check pack")),
            "{:?}",
            report.troubles
        );

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.from_unrecorded, report.repaired_by_copy), (0, 1));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_ne!(fx.store(1)?.get(&id)?, good);
        assert_eq!(fx.held()?, vec![true, true]);

        // With no good copy anywhere, the source supplies chunks in a new pack.
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let path = fx.store(1)?.path(&id)?;
        fx.catalog()?
            .record_pack_lost(first_pack(&fx.catalog()?, &id)?.pack, second)?;
        flip_a_bit(&fx.store(1)?, &id)?;
        fx.store(0)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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

    /// A destination that is removed changes what the others hold on record,
    /// not what can be recovered from them: a check finds nothing lacking at
    /// the one that is left. One that is added gets the catalog from the
    /// edit, and lacks the chunks of the latest version until a run supplies
    /// them.
    #[tokio::test]
    async fn a_check_tells_what_cannot_be_recovered_not_what_is_stale() -> Result<()> {
        let fx = setup(2).await?;
        let first = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[first.as_path()])?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());

        let added = fx.cfg.join("added");
        crate::engine::testing::set_destinations(
            &fx.cfg,
            "t",
            &[first.as_path(), added.as_path()],
        )?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(
            report.missing, 1,
            "the chunk of the latest version is owed there"
        );
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert!(
            fx.store(0)?
                .exists(&blake3_keyed_bytes(b"hello world", &fx.keys))
        );

        run_again(&fx).await?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());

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
                verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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

    /// A check writes nothing to the catalog, so it works on one that cannot
    /// be written; a repair does not.
    #[tokio::test]
    async fn a_check_reads_a_catalog_that_cannot_be_written() -> Result<()> {
        let fx = build(&[("a.txt", b"hello")], 1, false).await?;
        let unwritable = crate::engine::testing::Unwritable::new(&fx.cfg)?;

        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!((report.pack_copies.checked, report.missing), (1, 0));

        // The same check is all a repair does here, and it has to write.
        assert!(verify(&fx.cfg, "t", Some(fx.lock()?)).await.is_err());
        drop(unwritable);
        Ok(())
    }

    #[tokio::test]
    async fn a_repair_updates_the_recorded_copies() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        assert_eq!(fx.copies(&id)?, vec![true, true]);
        fx.store(0)?.remove(&id)?;
        assert_eq!(verify(&fx.cfg, "t", None).await?.pack_copies.missing, 1);
        assert_eq!(fx.copies(&id)?, vec![true, true]);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let kept = blake3_keyed_bytes(b"kept", &fx.keys);
        let lost = first_pack(&fx.catalog()?, &id)?.pack;
        fx.store(0)?.remove(&id)?;
        fx.store(1)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
    /// it fails for it, nothing there is looked at or written, its copy stays
    /// on record and keeps its key, and the blob is not sealed again under a
    /// new one. When the disk is back, the blob is copied from it.
    #[tokio::test]
    async fn a_destination_that_is_not_admitted_keeps_its_copy() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        let dest = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let away = dest.with_extension("away");
        fs::rename(dest, &away)?;
        fs::create_dir(dest)?;
        let namespace = make_namespace(dest, &fx.catalog()?)?;
        fx.store(1)?.remove(&id)?;

        let packs = || -> Result<i64> {
            Ok(rusqlite::Connection::open(fx.cfg.join("t.db"))?.query_row(
                "SELECT count(*) FROM Packs",
                [],
                |row| row.get(0),
            )?)
        };
        let before = packs()?;
        let refused = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
        let err = refused
            .err()
            .context("a destination not on record fails the repair")?;
        assert!(format!("{err:#}").contains("holds no marker"), "{err:#}");
        assert_eq!(packs()?, before, "nothing is sealed again");
        assert_eq!(fx.copies(&id)?, vec![true, false]);
        assert!(fs::read_dir(&namespace)?.next().is_none());

        // The disk is back: the blob is copied from it, under the same key.
        fs::remove_dir_all(dest)?;
        fs::rename(&away, dest)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        fx.store(1)?.remove(&id)?;
        let only_copy = pack_file(&fx, 0, &id)?;
        if !deny_access(&only_copy)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
        allow_writes(&only_copy)?;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("read error for pack")),
            "{troubles:?}"
        );
        assert_eq!(fx.copies(&id)?, vec![true, false]);
        assert_eq!(fx.held()?, vec![true, false]);

        // Readable again: the other destination gets its copy from it.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let shard = pack_file(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }

        let checked = verify(&fx.cfg, "t", None).await;
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        let mounted = fx.dests.first().ok_or_else(|| anyhow!("no dest0"))?.clone();
        let away = mounted.with_file_name("away");
        fs::rename(&mounted, &away)?;
        // What an unmounted disk leaves: its mount point, empty.
        fs::create_dir(&mounted)?;
        fx.store(1)?.remove(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let latest = catalog.latest_version()?;
        let told = |latest: Option<i64>| {
            let catalog = &catalog;
            async move {
                let mut report = VerifyReport::of(1);
                let mut began = Began::of(catalog, &catalog.destinations()?)?;
                began.latest = latest;
                tell_changes(catalog, &began, &mut report)?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let dest_id = catalog
            .destinations()?
            .first()
            .map(|dest| dest.id)
            .ok_or_else(|| anyhow!("no store"))?;
        catalog.record_pack_lost(first_pack(&catalog, &id)?.pack, dest_id)?;
        let mut report = VerifyReport::of(1);
        tell_changes(&catalog, &began, &mut report)?;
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
        tell_changes(&catalog, &began, &mut report)?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 0));
        assert_eq!(fx.held()?, vec![true, true]);
        Ok(())
    }

    #[tokio::test]
    async fn a_copy_that_is_gone_stops_counting_when_it_is_seen() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let hash = first_pack(&fx.catalog()?, &id)?.pack;
        fx.store(0)?.remove(&id)?;
        assert_eq!(verify(&fx.cfg, "t", None).await?.pack_copies.missing, 1);
        assert_eq!(fx.copies(&id)?, vec![true]);

        fs::remove_file(fx.src.join("a.txt"))?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!(report.pack_copies.missing, 1);
        assert_eq!(fx.holders(hash)?, Vec::<i64>::new());
        assert_eq!(fx.held()?, vec![false]);
        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_copy_does_not_gain_a_seal_when_another_holder_supplies_repair()
    -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let other = blake3_keyed_bytes(b"other pack", &fx.keys);
        fx.store(1)?.remove(&id)?;
        fx.store(1)?.remove(&other)?;
        fs::remove_file(fx.src.join("a.txt"))?;
        let unread = fx.store(0)?.path(&id)?;
        if !deny_access(&unread)? {
            return Ok(());
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let mut report = VerifyReport::of(2);
        let repaired = verify_reporting(
            &fx.cfg,
            "t",
            Some(fx.lock()?),
            Depth::Size,
            None,
            Reporting {
                outage_warning: None,
                progress: None,
                report: Some(&mut report),
            },
        )
        .await;
        // It cannot publish there either, so the command fails.
        assert!(
            matches!(&repaired, Err(err) if format!("{err:#}").contains("publication refused")),
            "{:?}",
            repaired.err()
        );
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        // In the first destination a directory is where the blob was; the third
        // lost it.
        let blob = fx.store(0)?.path(&id)?;
        fs::remove_file(&blob)?;
        fs::create_dir(&blob)?;
        fx.store(2)?.remove(&id)?;

        // The first destination gets a repack alongside the directory.
        // The third destination can take the original pack.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.troubles.len(), report.repaired_by_copy), (0, 2));
        assert_eq!(fx.copies(&id)?, vec![false, true, false]);
        assert_eq!(fx.held()?, vec![true, true, true]);
        assert_eq!(restore_content(&fx, &id).await?, b"hello world");

        // Removing the directory clears the conflict without another write.
        fs::remove_dir(&blob)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fs::remove_file(fx.src.join("a.txt"))?;
        let dests: Vec<&Path> = fx.dests.iter().map(PathBuf::as_path).collect();
        let first = dests.first().copied().ok_or_else(|| anyhow!("no dest"))?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[first])?;
        crate::engine::testing::set_destinations(&fx.cfg, "t", &dests)?;

        // What is at the second destination now could be anything.
        fx.store(1)?
            .put(&id, b"not what the catalog has a key for")?;
        assert_eq!(fx.held()?, vec![true, false]);
        assert_eq!(verify(&fx.cfg, "t", None).await?.missing, 1);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 1));
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(
            fx.store(1)?.get(&id)?,
            b"not what the catalog has a key for"
        );
        assert_eq!(fx.held()?, vec![true, true]);

        fx.store(1)?.remove(&id)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let store = fx.store(0)?;
        store.remove(&id)?;

        let report = verify(&fx.cfg, "t", None).await?;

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
            lock: fx.lock()?,
        })
        .await?;

        let id = blake3_keyed_bytes(b"only under an invalid name", &fx.keys);
        let store = fx.store(0)?;
        store.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;

        let _held = fx.lock()?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.pack_copies.missing, 1);
        assert!(!fx.store(0)?.exists(&id));

        Ok(())
    }

    #[tokio::test]
    async fn a_repair_under_another_backups_lock_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;

        let other = CatalogLock::try_acquire(&fx.cfg, "other")?;
        let Err(err) = verify(&fx.cfg, "t", Some(other)).await else {
            return Err(anyhow!("a repair ran under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!fx.store(0)?.exists(&id));

        Ok(())
    }

    async fn store_unused_pack(fx: &Fixture, content: &[u8]) -> Result<(PackHash, PathBuf)> {
        use crate::engine::pack::PackBuilder;
        let catalog = fx.catalog()?;
        let lock = std::sync::Arc::new(fx.lock()?);
        let sessions = catalog.format1_writer(&lock)?.session_sealer(&lock, 0)?;
        let mut builder = PackBuilder::new(&Scratch::new(&fx.cfg), sessions.pack_key()?)?;
        builder.push(content, fx.keys.chunk(content))?;
        let (pack, proposal) = builder.finish()?;
        drop(sessions);
        drop(lock);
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
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.pack_copies.checked, 3);
        assert_eq!(report.missing, 0);

        fs::remove_file(path)?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!((report.pack_copies.missing, report.missing), (1, 0));
        assert_eq!(fx.holders(pack)?.len(), 1);
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.pack_copies.missing, report.missing), (1, 0));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert_eq!(fx.holders(pack)?, Vec::<i64>::new());
        assert_eq!(fx.held()?, vec![true, true]);

        fs::write(fx.src.join("back.txt"), contents)?;
        assert_eq!(run_again(&fx).await?.stored_packs, 1);
        let id = blake3_keyed_bytes(contents, &fx.keys);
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
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!((report.pack_copies.missing, report.damaged), (0, 0));
        let report = deep_check(&fx).await?;
        assert_eq!(
            (report.pack_copies.missing, report.damaged, report.missing),
            (1, 1, 0)
        );
        assert_eq!(fx.holders(pack)?.len(), 1);
        let report = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Bytes, None).await?;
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
                let id = blake3_keyed_bytes(b"hello world", &fx.keys);
                let first = pack_file(&fx, 0, &id)?;
                let good = fs::read(&first)?;
                fx.store(2)?.remove(&id)?;
                fs::remove_file(fx.src.join("a.txt"))?;
                let pending = false;

                let (cfg, lock) = (fx.cfg.clone(), fx.lock()?);
                let mut stepper = Stepper::hold().await?;
                let repair = tokio::spawn(async move { verify(&cfg, "t", Some(lock)).await });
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let first = pack_file(&fx, 0, &id)?;
        let second = pack_file(&fx, 1, &id)?;
        let mut first_bytes = fs::read(&first)?;
        let mut second_bytes = fs::read(&second)?;
        *first_bytes.first_mut().context("missing salt")? ^= 1;
        let end = fx.store(1)?.body_end(&id)?;
        *second_bytes
            .get_mut(end.checked_sub(1).context("missing encoding")?)
            .context("missing encoding")? ^= 1;
        fs::write(&first, first_bytes)?;
        fs::write(&second, second_bytes)?;
        fx.store(2)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let tmp = crate::engine::testing::namespace_dir(a)?.join(".tmp");
        let permissions = fs::metadata(&tmp)?.permissions();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o500))?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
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
            let id = blake3_keyed_bytes(b"hello world", &fx.keys);
            fx.store(0)?.remove(&id)?;
            let missing = pack_file(&fx, 0, &id)?;

            // The repair stands still at its first look at a destination.
            let stepper = Stepper::hold().await?;
            let (cfg, lock) = (fx.cfg.clone(), fx.lock()?);
            let repair = tokio::spawn(async move { verify(&cfg, "t", Some(lock)).await });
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
            let id = blake3_keyed_bytes(b"hello world", &fx.keys);
            fx.store(1)?.remove(&id)?;
            fx.store(2)?.remove(&id)?;
            let last = pack_file(&fx, 2, &id)?;
            let destinations = fx.catalog()?.destinations()?;
            let second = destinations.get(1).context("second destination")?.id;
            let third = destinations.get(2).context("third destination")?.id;

            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let hooks = held_at(third, &gate);
            let mut stepper = Stepper::hold().await?;
            let (cfg, lock) = (fx.cfg.clone(), fx.lock()?);
            let repair = tokio::spawn(
                HOOKS.scope(hooks, async move { verify(&cfg, "t", Some(lock)).await }),
            );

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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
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

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
        allow_writes(&shard)?;
        let report = repaired?;
        assert_eq!((report.repaired_by_copy, report.troubles.len()), (1, 1));
        // The third destination is repaired and sealed again; the second is not
        // sealed on the strength of a record nobody could check.
        assert_eq!(fx.held()?, vec![true, false, true]);

        // The repair that can look finds the blob gone, stores it, and seals.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let shard = pack_file(&fx, 0, &id)?
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow!("no pack directory"))?
            .to_path_buf();
        fs::remove_dir_all(&shard)?;
        fs::write(&shard, b"not a directory")?;
        fx.store(1)?.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let broken = fx.store(0)?;
        let healthy = fx.store(1)?;
        broken.remove(&id)?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        for dest in 0..fx.dests.len() {
            fx.store(dest)?.remove(&id)?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reseal_does_not_read_a_source_through_a_symlink() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;

        // The only source with that content is now a symlink to a file with the
        // same bytes outside the backed-up directory.
        let outside = fx.cfg.join("outside.txt");
        fs::write(&outside, b"hello world")?;
        fs::remove_file(fx.src.join("a.txt"))?;
        std::os::unix::fs::symlink(&outside, fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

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
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;

        let outside = fx.cfg.join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("a.txt"), b"hello world")?;
        fs::remove_dir_all(fx.src.join("sub"))?;
        std::os::unix::fs::symlink(&outside, fx.src.join("sub"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;

        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id.to_hex()]);

        Ok(())
    }

    /// A repair that cannot use its temporary directory repairs nothing. A
    /// check keeps no blob, and needs none.
    #[tokio::test]
    async fn a_repair_needs_its_temporary_directory() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        fx.store(0)?.remove(&id)?;
        let missing = fx.cfg.join("missing");

        let checked = verify_to(&fx.cfg, "t", None, Depth::Size, Some(&missing)).await?;
        assert_eq!(checked.pack_copies.missing, 1);

        let repaired = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Size, Some(&missing)).await;
        let Err(err) = repaired else {
            return Err(anyhow!("a repair went on without its temporary directory"));
        };
        assert!(
            format!("{err:#}").contains("temporary directory"),
            "{err:#}"
        );
        assert!(!fx.store(0)?.exists(&id));

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!(report.repaired_by_reseal, 1);

        Ok(())
    }

    #[tokio::test]
    async fn verify_passes_when_all_packs_present() -> Result<()> {
        let fx = setup(2).await?;
        let report = verify(&fx.cfg, "t", None).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.destinations, 2);
        Ok(())
    }

    /// Deduplicated content has several source paths; losing one must not make the
    /// blob unrecoverable as long as a duplicate source survives.
    #[tokio::test]
    async fn reseal_uses_a_surviving_duplicate_source() -> Result<()> {
        let fx = build(&[("dup1.txt", b"same"), ("dup2.txt", b"same")], 1, false).await?;
        let id = blake3_keyed_bytes(b"same", &fx.keys);

        // One blob for both files; remove it and delete only the first source.
        fx.store(0)?.remove(&id)?;
        fs::remove_file(fx.src.join("dup1.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
        let gone = blake3_keyed_bytes(b"alpha", &fx.keys);
        fx.store(0)?.remove(&gone)?;

        let report = verify(&fx.cfg, "t", None).await?;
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
        let report = verify(&fx.cfg, "t", None).await?;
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
        let id = blake3_keyed_bytes(&content, &fx.keys);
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
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
        assert!(fx.counted_pack_paths(0)?.iter().any(|path| path.is_file()));
        assert!(scratch_is_empty()?);

        // Gone everywhere: sealed again from the source, under a new key.
        for dest in 0..2 {
            for path in fx.counted_pack_paths(dest)? {
                fs::remove_file(path)?;
            }
        }
        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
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
            .map(|(_, c)| blake3_keyed_bytes(c, &fx.keys))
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

        let report = verify(&fx.cfg, "t", None).await?;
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

        let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
        assert_eq!(report.repaired_by_reseal, 0);

        let mut ids: Vec<String> = ids.iter().map(ContentId::to_hex).collect();
        ids.sort();
        assert_eq!(report.unrecoverable, ids);
        Ok(())
    }
}
