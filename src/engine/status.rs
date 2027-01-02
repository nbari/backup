//! `status`: whether the latest version of a backup is safely at every
//! destination, and what is missing where. Health comes from the catalog.
//! Capacity also uses local filesystem observations.

use crate::{
    db::sqlite::{CatalogStatus, DestinationStatus, LatestVersion, Publication, Tally},
    engine::{
        capacity::{self, Capacity, DiskProbe, Shortages, SizeLimit},
        prune::open_catalog,
        run::unread_hint,
        verify::Sample,
    },
    storage::{DestinationKind, Namespace, local::LocalStore, s3::S3Store},
    utils::format::{JsonPaths, escaped_path, escaped_text, format_duration, json_paths, utc},
};
use anyhow::{Result, ensure};
use indicatif::BinaryBytes;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(test)]
mod tests;

/// The version of the JSON object `status --json` prints. Its fields are a
/// public interface. A breaking change gets a new number.
pub const JSON_SCHEMA: u32 = 3;

/// How far ahead of the clock the latest version may be dated before the
/// backup is not ok: a little skew between hosts or after a clock step is
/// no alarm, a version dated later than that keeps `--max-age` from firing
/// until the clock reaches it.
pub const CLOCK_TOLERANCE: i64 = 300;

/// Where a backup stands, as its catalog has it, and the verdict.
#[derive(Debug)]
pub struct Report {
    pub name: String,
    pub catalog: CatalogStatus,
    /// Seconds from the completion of the latest version to the time of the
    /// report; 0 when it is dated after that time.
    pub age: Option<i64>,
    /// Why the backup is not ok: none when it is.
    pub reasons: Vec<String>,
    read_ages: BTreeMap<i64, ReadAge>,
    pub(crate) capacity: BTreeMap<i64, Capacity>,
    pub(crate) size_limits: BTreeMap<i64, SizeLimit>,
    pub(crate) size_limit_warnings: Vec<String>,
    /// Catalogs a person gave up for prune. Told, and no alarm by themselves.
    pub(crate) given_up_heads: Vec<String>,
}

/// The status of backup `name` at `now` (Unix seconds); with `max_age`, a
/// latest version that completed longer ago than that is not ok; with
/// `allow_behind`, a destination that does not seal the latest version is no
/// reason while the newest version it seals completed no longer ago than that
/// and another destination seals the latest (rotated disks, see [`Behind`]).
///
/// # Errors
/// Returns an error if the backup does not exist or its catalog cannot be
/// read: [`crate::engine::lock::CatalogBusy`] while another command holds it
/// exclusively (a writer that finished a rollback), the
/// readers' refusal when it is in an older one.
pub fn status(
    config: &Path,
    name: &str,
    now: i64,
    max_age: Option<Duration>,
    allow_behind: Option<Duration>,
) -> Result<Report> {
    status_with_limits(config, name, now, max_age, allow_behind, &[])
}

pub(crate) fn status_with_limits(
    config: &Path,
    name: &str,
    now: i64,
    max_age: Option<Duration>,
    allow_behind: Option<Duration>,
    requested: &[(i64, u64)],
) -> Result<Report> {
    status_with_losses(config, name, now, max_age, allow_behind, requested, None)
}

pub(crate) fn status_with_losses(
    config: &Path,
    name: &str,
    now: i64,
    max_age: Option<Duration>,
    allow_behind: Option<Duration>,
    requested: &[(i64, u64)],
    losses: Option<&mut crate::db::sqlite::LossVisitor<'_>>,
) -> Result<Report> {
    let configuration = |err| crate::db::space::configuration(err, config);
    let catalog = open_catalog(config, name).map_err(configuration)?;
    let read = catalog
        .status_with_losses(now, losses, |destinations| {
            let (limits, warnings) = capacity::limits(
                requested,
                destinations.iter().map(|site| (site.dest_id, site.kind)),
            );
            ensure!(warnings.is_empty(), "{}", warnings.join("\n"));
            Ok(limits)
        })
        .map_err(configuration)?;
    let namespace = catalog.backup_id().ok().map(|id| Namespace::format1(&id));
    drop(catalog);
    let (snapshot, limits, decisions) = (read.status, read.checked, read.given_up_heads);
    let (size_limits, size_limit_warnings) = capacity::configured_limits(read.limits);

    let shortages = Shortages::read(config, name);
    let disks = snapshot.destinations.iter().filter_map(|site| {
        let namespace = namespace.as_ref()?;
        (site.kind == DestinationKind::Filesystem && site.refused().is_none()).then_some(())?;
        Some(DiskProbe {
            id: site.dest_id,
            store: LocalStore::at(&site.target, namespace),
            ident: site.ident?,
        })
    });
    let spaces = capacity::disk_spaces(disks.collect());
    let growth = capacity::disk_growth(
        &spaces,
        snapshot
            .destinations
            .iter()
            .map(|site| (site.dest_id, site.growth_bytes)),
    );
    let mut report = Report::new(name, snapshot, now, max_age, allow_behind);
    for decision in decisions {
        let label = report
            .catalog
            .destinations
            .iter()
            .find(|s| s.ident == Some(decision.marker))
            .map_or_else(
                || "Detached destination".to_owned(),
                DestinationStatus::label,
            );
        report.given_up_heads.push(format!(
            "{}: {} (recorded then, not checked here)",
            escaped_text(&label),
            decision.description()
        ));
    }
    report.size_limits = size_limits;
    report.size_limit_warnings = size_limit_warnings;
    for site in &report.catalog.destinations {
        let measure = match site.kind {
            DestinationKind::Filesystem => {
                let space = spaces.get(&site.dest_id).copied();
                let written = space.and_then(|space| growth.get(&space.device).copied());
                let shortage = site.ident.and_then(|ident| shortages.get(ident, space));
                Capacity::disk(space, written, shortage)
            }
            DestinationKind::S3 => Capacity::s3(
                site.known_s3_bytes,
                site.growth_bytes,
                limits.get(&site.dest_id).copied(),
            ),
            DestinationKind::Detached => continue,
        };
        report.capacity.insert(site.dest_id, measure);
    }
    Ok(report)
}

#[derive(Debug, Serialize)]
struct ReadAge {
    seconds: Option<u64>,
    limit_seconds: u64,
    ok: bool,
}

impl ReadAge {
    fn text(&self) -> String {
        let age = match self.seconds {
            Some(age) => format_duration(Duration::from_secs(age)),
            None if self.ok => return "no packs".to_owned(),
            None => "unknown storage date".to_owned(),
        };
        let limit = format_duration(Duration::from_secs(self.limit_seconds));
        let verdict = if self.ok { "ok" } else { "not ok" };
        format!("{age} (limit {limit}, {verdict})")
    }
}

impl Report {
    pub(crate) fn check_read_age(&mut self, now: i64, limit: Duration) {
        let limit_seconds = limit.as_secs();
        for site in &self.catalog.destinations {
            let seconds = site
                .oldest_read_or_upload
                .map(|date| now.abs_diff(date.min(now)));
            let ok = match seconds {
                Some(age) => age <= limit_seconds,
                None => site.packs.count == 0,
            };
            let age = ReadAge {
                seconds,
                limit_seconds,
                ok,
            };
            if !ok {
                self.reasons.push(format!(
                    "Pack read age at {}: {}. Run `backup verify {} --deep` and import the dates with the next run.",
                    named(site), age.text(), self.name
                ));
            }
            self.read_ages.insert(site.dest_id, age);
        }
    }

    #[must_use]
    pub fn new(
        name: &str,
        catalog: CatalogStatus,
        now: i64,
        max_age: Option<Duration>,
        allow_behind: Option<Duration>,
    ) -> Self {
        let age = catalog
            .latest
            .map(|latest| now.saturating_sub(latest.completed_at).max(0));
        let reasons = reasons(name, &catalog, now, max_age, allow_behind);
        Self {
            name: name.to_owned(),
            catalog,
            age,
            reasons,
            read_ages: BTreeMap::new(),
            capacity: BTreeMap::new(),
            size_limits: BTreeMap::new(),
            size_limit_warnings: Vec::new(),
            given_up_heads: Vec::new(),
        }
    }

    /// There is a completed version, at least one destination is configured,
    /// the version is sealed at every one (or, with `--allow-behind`, at one
    /// at least, and each other one seals a version recent enough), none is
    /// refused by its record
    /// alone, no destination's published catalog is to be replaced by a
    /// fresh one, it is not dated ahead of the clock, and it is not older
    /// than the limit given. Its entries have no unreadable paths, torn
    /// files or files whose loss a person accepted.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.reasons.is_empty()
    }

    /// The report as one JSON object (schema [`JSON_SCHEMA`]).
    ///
    /// # Errors
    /// Returns an error if a time on record is out of range.
    pub fn json(&self) -> Result<String> {
        let latest = match (self.catalog.latest, self.age) {
            (Some(latest), Some(age)) => Some(JsonLatest {
                version: latest.version,
                completed_at: jiff::Timestamp::from_second(latest.completed_at)?.to_string(),
                completed_at_unix: latest.completed_at,
                age_seconds: age,
            }),
            _ => None,
        };
        let has_latest = latest.is_some();
        Ok(serde_json::to_string(&JsonReport {
            schema: JSON_SCHEMA,
            name: &self.name,
            ok: self.ok(),
            reasons: &self.reasons,
            size_limit_warnings: &self.size_limit_warnings,
            given_up_heads: &self.given_up_heads,
            catalog_format: self.catalog.format,
            versions: JsonVersions {
                completed: self.catalog.completed,
                pruned: self.catalog.pruned,
            },
            latest,
            history: self.catalog.history.as_ref(),
            oldest_restorable_version: self.catalog.oldest_restorable,
            unreadable_paths: has_latest.then(|| {
                let mut paths = self.catalog.unreadable.other.clone();
                paths.merge(self.catalog.unreadable.missing_mounts.clone());
                paths.merge(self.catalog.unreadable.vanished.clone());
                json_paths(&paths)
            }),
            torn_paths: has_latest.then(|| json_paths(&self.catalog.torn)),
            given_up_paths: has_latest.then(|| json_paths(&self.catalog.given_up)),
            unread_reasons: has_latest.then_some(&self.catalog.unreadable.reasons),
            destinations: self
                .catalog
                .destinations
                .iter()
                .map(|destination| {
                    JsonDestination::of(
                        destination,
                        has_latest,
                        self.capacity.get(&destination.dest_id),
                        self.read_ages.get(&destination.dest_id),
                        self.size_limits.get(&destination.dest_id),
                    )
                })
                .collect(),
        })?)
    }

    /// The report as text: the backup, one block per destination, and last one
    /// line per reason it is not ok.
    ///
    /// # Errors
    /// Returns an error if the output cannot be written.
    pub fn write_text(&self, out: &mut impl Write) -> std::io::Result<()> {
        let verdict = if self.ok() { "ok" } else { "not ok" };
        writeln!(out, "Backup \"{}\": {verdict}", self.name)?;
        field(out, "Catalog format", &self.catalog.format.to_string())?;
        field(
            out,
            "Versions",
            &format!(
                "{} completed, {} pruned",
                self.catalog.completed, self.catalog.pruned
            ),
        )?;
        let latest = match (self.catalog.latest, self.age) {
            (Some(latest), Some(age)) => format!(
                "{}, completed {} ({} ago){}",
                latest.version,
                utc(latest.completed_at),
                format_duration(Duration::from_secs(u64::try_from(age).unwrap_or(0))),
                given_up(&self.catalog.given_up)
            ),
            _ => "none".to_owned(),
        };
        field(out, "Latest version", &latest)?;
        if let Some(history) = &self.catalog.history {
            field(out, "Files read", &history.files_read.to_string())?;
            field(out, "Files carried", &history.files_carried.to_string())?;
            field(out, "Unread paths", &history.files_unread.to_string())?;
        }
        field(
            out,
            "Oldest restorable",
            &self
                .catalog
                .oldest_restorable
                .map_or_else(|| "none".into(), |version| version.to_string()),
        )?;
        for destination in &self.catalog.destinations {
            writeln!(out)?;
            self.write_destination(out, destination)?;
        }
        if !self.reasons.is_empty() {
            writeln!(out)?;
            for reason in &self.reasons {
                writeln!(out, "{}", escaped_text(reason))?;
            }
        }
        Ok(())
    }

    fn write_destination(
        &self,
        out: &mut impl Write,
        destination: &DestinationStatus,
    ) -> std::io::Result<()> {
        writeln!(
            out,
            "Destination {}: {} ({})",
            destination.dest_id,
            escaped_text(&destination.label()),
            kind_word(destination.kind)
        )?;
        let yes_no = |value: bool| if value { "yes" } else { "no" };
        let version =
            |value: Option<i64>| value.map_or_else(|| "none".to_owned(), |v| v.to_string());
        field(out, "  Enrolled", yes_no(destination.enrolled))?;
        field(out, "  Latest held", &version(destination.latest_held))?;
        let sealed = destination.latest_sealed.map_or_else(
            || "none".to_owned(),
            |sealed| format!("{}, completed {}", sealed.version, utc(sealed.completed_at)),
        );
        field(out, "  Latest sealed", &sealed)?;
        if let Some(latest) = self.catalog.latest {
            field(
                out,
                &format!("  Version {}", latest.version),
                &latest_state(destination),
            )?;
        }
        if destination.kind == DestinationKind::S3 {
            field(
                out,
                "  Retention",
                &destination.retention.map_or_else(
                    || "the bucket default".to_owned(),
                    |retention| retention.to_string(),
                ),
            )?;
        }
        field(out, "  Packs", &tally(destination.packs))?;
        field(
            out,
            "  Oldest full read",
            &destination
                .oldest_full_read
                .map_or_else(|| "none".to_owned(), utc),
        )?;
        field(
            out,
            "  Never read in full",
            &destination.packs_never_read.to_string(),
        )?;
        if let Some(age) = self.read_ages.get(&destination.dest_id) {
            field(out, "  Pack read age", &age.text())?;
        }
        if let Some(capacity) = self.capacity.get(&destination.dest_id) {
            field(out, "  Space", &capacity.text(destination.kind))?;
            if destination.kind == DestinationKind::S3 {
                writeln!(out, "  {}", capacity::S3_SCOPE)?;
            }
        }
        if let Some(limit) = self.size_limits.get(&destination.dest_id) {
            field(out, "  Size limit", &limit.text())?;
        }
        if destination.unconfirmed_writes.count > 0 {
            field(
                out,
                "  Unconfirmed writes",
                &tally(destination.unconfirmed_writes),
            )?;
        }
        if destination.conflicts.count > 0 {
            field(out, "  Conflicts", &tally(destination.conflicts))?;
        }
        field(out, "  Catalog", &catalog_state(destination.publication))?;
        if destination.retiring.count > 0 || destination.deletes.pending > 0 {
            field(out, "  Prune", &prune_state(destination))?;
        }
        for notice in &destination.deletes.refusals {
            let locked = notice
                .split_once(": ")
                .is_some_and(|(_, reason)| reason.starts_with(S3Store::LOCK_REASON));
            let label = if locked {
                "  Locked delete"
            } else {
                "  Refused delete"
            };
            field(out, label, &escaped_text(notice))?;
        }
        Ok(())
    }
}

/// The width of the names of the fields of the text output.
const FIELD: usize = 22;

fn field(out: &mut impl Write, name: &str, value: &str) -> std::io::Result<()> {
    writeln!(out, "{:<FIELD$}{value}", format!("{name}:"))
}

fn bytes(count: u64) -> String {
    BinaryBytes(count).to_string()
}

fn tally(tally: Tally) -> String {
    format!("{} ({})", tally.count, bytes(tally.bytes))
}

const fn kind_word(kind: DestinationKind) -> &'static str {
    match kind {
        DestinationKind::Filesystem => "disk",
        DestinationKind::S3 => "S3",
        DestinationKind::Detached => "detached",
    }
}

fn latest_state(destination: &DestinationStatus) -> String {
    match (
        destination.holds_latest,
        destination.sealed_latest,
        destination.coverage,
    ) {
        (true, true, _) => "held, sealed".to_owned(),
        (true, false, _) => "held, not sealed".to_owned(),
        (false, _, Some(coverage)) => format!(
            "not held: {} chunk(s) ({}) owed, {} chunk(s) ({}) held",
            coverage.owed_chunks,
            bytes(coverage.owed_bytes),
            coverage.held_chunks,
            bytes(coverage.held_bytes)
        ),
        (false, _, None) => "not held".to_owned(),
    }
}

/// What the latest version lacks for good: never told as plain complete
/// while a person accepted the loss of some of its files.
fn given_up(paths: &Sample<PathBuf>) -> String {
    if paths.is_empty() {
        String::new()
    } else {
        format!(", complete except {} file(s) given up", paths.len())
    }
}

fn catalog_state(publication: Publication) -> String {
    let mut parts = vec![publication.credited_gen.map_or_else(
        || "no credit".to_owned(),
        |generation| format!("credited generation {generation}"),
    )];
    if let Some(generation) = publication.pending_gen {
        parts.push(format!("generation {generation} pending"));
    }
    if publication.owed {
        parts.push("publication owed".to_owned());
    }
    if publication.fresh_required {
        parts.push("fresh publication required".to_owned());
    }
    if let Some(generation) = publication.recovered_gen {
        parts.push(format!(
            "not published since the catalog was recovered (from generation {generation})"
        ));
    }
    if publication.prune_barrier_pending {
        parts.push("prune waits for a publication".to_owned());
    }
    parts.join(", ")
}

fn prune_state(destination: &DestinationStatus) -> String {
    let d = &destination.deletes;
    let mut state = format!(
        "{} retiring pack(s) ({}), {} delete(s) pending, {} with reasons",
        destination.retiring.count,
        bytes(destination.retiring.bytes),
        destination.deletes.pending,
        destination.deletes.refused
    );
    if d.held + d.timed != 0 {
        state = format!(
            "{state}; {} retained, {} on legal hold, {} overdue for recheck, {} other pending",
            d.timed,
            d.held,
            d.overdue,
            d.pending - d.timed - d.held
        );
        if let Some(time) = d.earliest_retry {
            state = format!("{state}; earliest recorded retry {}", utc(time));
        }
    }
    if destination.retiring.count != 0 {
        state.push_str(
            "; retiring work holds back new retention except for proved R2 lock deferrals",
        );
    }
    state
}

/// How a reason names a destination: its number, kind and label.
fn named(destination: &DestinationStatus) -> String {
    format!(
        "destination {} ({} {})",
        destination.dest_id,
        kind_word(destination.kind),
        destination.label()
    )
}

/// What `--allow-behind` lets pass: a destination that does not seal the
/// latest version, while the newest version it seals completed no longer ago
/// than `limit` and another destination seals the latest. A disk that is
/// rotated out seals the version of its last run there, and gets older until
/// it comes back; one that never comes back (a disk that died) is told once
/// the limit is past.
#[derive(Clone, Copy, Debug)]
struct Behind {
    limit: Duration,
    now: i64,
    /// Whether one destination at least seals the latest version.
    sealed_somewhere: bool,
}

impl Behind {
    /// How long ago `version` was completed; nothing when it is dated ahead.
    fn age(self, version: LatestVersion) -> Duration {
        Duration::from_secs(
            u64::try_from(self.now.saturating_sub(version.completed_at)).unwrap_or(0),
        )
    }

    /// How far ahead of the clock `version` is dated, in seconds.
    fn ahead(self, version: LatestVersion) -> i64 {
        version.completed_at.saturating_sub(self.now)
    }

    /// Whether `destination` not sealing the latest version is no reason:
    /// it can hold records (enrolled, not detached), another destination
    /// seals the latest, and the newest version it seals is recent enough
    /// and not dated more than [`CLOCK_TOLERANCE`] ahead of the clock (its
    /// age would be nothing until the clock reaches it).
    fn allows(self, destination: &DestinationStatus) -> bool {
        self.sealed_somewhere
            && destination.can_hold_records()
            && destination.latest_sealed.is_some_and(|sealed| {
                self.ahead(sealed) <= CLOCK_TOLERANCE && self.age(sealed) <= self.limit
            })
    }

    /// What is added to the reason of a destination it does not let pass:
    /// the newest version sealed there and its age.
    fn told(self, destination: &DestinationStatus) -> String {
        let limit = format_duration(self.limit);
        match destination.latest_sealed {
            None => format!("; no version is sealed there (--allow-behind {limit})"),
            Some(sealed) if self.ahead(sealed) > CLOCK_TOLERANCE => format!(
                "; the newest version sealed there is {}, dated {} in the future ({}): check the \
                 clock (--allow-behind {limit})",
                sealed.version,
                format_duration(Duration::from_secs(
                    u64::try_from(self.ahead(sealed)).unwrap_or(0)
                )),
                utc(sealed.completed_at)
            ),
            Some(sealed) if !self.sealed_somewhere => format!(
                "; the newest version sealed there is {}, completed {} ago, and no destination \
                 seals the latest",
                sealed.version,
                format_duration(self.age(sealed))
            ),
            Some(sealed) => format!(
                "; the newest version sealed there is {}, completed {} ago (--allow-behind \
                 {limit})",
                sealed.version,
                format_duration(self.age(sealed))
            ),
        }
    }
}

fn reasons(
    name: &str,
    catalog: &CatalogStatus,
    now: i64,
    max_age: Option<Duration>,
    allow_behind: Option<Duration>,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if catalog.latest.is_none() {
        reasons.push("No completed version".to_owned());
    }
    let behind = allow_behind.map(|limit| Behind {
        limit,
        now,
        sealed_somewhere: catalog
            .destinations
            .iter()
            .any(|destination| destination.sealed_latest),
    });
    for destination in &catalog.destinations {
        for reason in destination_reasons(name, destination, catalog.latest) {
            match reason {
                Reason::Standing(why) => reasons.push(why),
                Reason::Unsealed(why) => match behind {
                    None => reasons.push(why),
                    Some(behind) if behind.allows(destination) => {}
                    Some(behind) => reasons.push(format!("{why}{}", behind.told(destination))),
                },
            }
        }
    }
    if catalog.destinations.is_empty() {
        reasons.push("No destination configured".to_owned());
    }
    let unread = &catalog.unreadable;
    if !unread.other.is_empty() {
        reasons.push(format!(
            "Latest version could not read {} path(s): {}. {}",
            unread.other.len(),
            path_sample(&unread.other),
            unread_hint(name)
        ));
    }
    if !unread.path_limits.is_empty() {
        reasons.push(format!(
            "Latest version skipped paths exceeding the catalog byte limit under {}",
            path_sample(&unread.path_limits)
        ));
    }
    if !unread.missing_mounts.is_empty() {
        reasons.push(format!(
            "Latest version carried entries for missing mounts at or around: {}",
            path_sample(&unread.missing_mounts)
        ));
    }
    if !catalog.torn.is_empty() {
        reasons.push(format!(
            "Latest version contains {} file(s) that changed while being read: {}",
            catalog.torn.len(),
            path_sample(&catalog.torn)
        ));
    }
    if !catalog.given_up.is_empty() {
        reasons.push(format!(
            "Latest version is complete except {} file(s) given up, whose loss was accepted: {} \
             (`backup status {name} --losses` lists every affected path and kept version)",
            catalog.given_up.len(),
            path_sample(&catalog.given_up)
        ));
    }
    if let Some(latest) = catalog.latest {
        let ahead = latest.completed_at.saturating_sub(now);
        if ahead > CLOCK_TOLERANCE {
            reasons.push(format!(
                "Latest version is dated {} in the future ({}): check the clock",
                format_duration(Duration::from_secs(u64::try_from(ahead).unwrap_or(0))),
                utc(latest.completed_at)
            ));
        }
        let age = Duration::from_secs(
            u64::try_from(now.saturating_sub(latest.completed_at)).unwrap_or(0),
        );
        if let Some(limit) = max_age
            && age > limit
        {
            reasons.push(format!(
                "Latest version is {} old (limit {})",
                format_duration(age),
                format_duration(limit)
            ));
        }
    }
    reasons
}

fn path_sample(sample: &Sample<PathBuf>) -> String {
    let paths: Vec<_> = sample
        .iter()
        .take(3)
        .map(|path| escaped_path(path))
        .collect();
    let more = sample.len() - paths.len();
    let paths = paths.join(", ");
    if more == 0 {
        paths
    } else {
        format!("{paths} ({more} more)")
    }
}

/// One reason a destination gives why the backup is not ok.
enum Reason {
    /// The latest version is not sealed there: the one reason
    /// `--allow-behind` can waive ([`Behind`]).
    Unsealed(String),
    /// Any other: it stands whatever `--allow-behind` says.
    Standing(String),
}

/// Why the backup is not ok at one destination: its store is refused by its
/// record alone; the latest version is not sealed there; a fresh publication
/// is required there.
fn destination_reasons(
    name: &str,
    destination: &DestinationStatus,
    latest: Option<LatestVersion>,
) -> Vec<Reason> {
    let mut reasons = Vec::new();
    // What it holds on record is of no use while no command opens its store:
    // `verify` and `run` refuse it with the same words.
    if let Some(why) = destination.refused() {
        reasons.push(Reason::Standing(format!(
            "Not used: {}: {why}",
            named(destination)
        )));
    }
    if let Some(latest) = latest {
        if !destination.sealed_latest {
            reasons.push(Reason::Unsealed(format!(
                "Not sealed at {}: {}",
                named(destination),
                not_sealed(name, destination, latest.version)
            )));
        }
        if destination.publication.fresh_required {
            // `verify --repair` asks for a fresh one where it finds a piece
            // or the manifest of the catalog published there gone or
            // damaged, and publishes it at once. Until one is acknowledged
            // there no version is sealed there and the credit stays: what
            // is on record against that copy is a reason of its own.
            // Whether a command can publish there is up to its admission,
            // which reads the destination: status does not.
            reasons.push(Reason::Standing(format!(
                "Catalog at {} to be published afresh: part of the one there is gone or \
                 damaged, or a run found an older copy in its place (the next run or `verify --repair` publishes a fresh one there once it \
                 admits the destination; `backup verify {name}` tells what is there). Where that \
                 finds it behind its record, put back what is gone, or add a new, empty \
                 destination and repair: removing this one and adding it again does not help",
                named(destination)
            )));
        }
    }
    reasons
}

/// Why the latest version is not sealed at a destination: the first of what
/// stands in the way.
fn not_sealed(name: &str, destination: &DestinationStatus, version: i64) -> String {
    if destination.kind == DestinationKind::Detached {
        "detached, at no place".to_owned()
    } else if !destination.enrolled {
        "never enrolled, nothing is on record there".to_owned()
    } else if !destination.holds_latest {
        match destination.coverage {
            Some(coverage) if coverage.owed_chunks > 0 => format!(
                "{} chunk(s) ({}) of version {version} not stored there",
                coverage.owed_chunks,
                bytes(coverage.owed_bytes)
            ),
            _ => format!(
                "version {version} not yet recorded as held (the next run or repair checks it)"
            ),
        }
    } else if let Some(generation) = destination.publication.pending_gen {
        format!("publication pending (generation {generation})")
    } else if destination.publication.recovered_gen.is_some() {
        format!(
            "this catalog was recovered and has not published there yet (the next run or \
             `verify --repair` publishes there once it admits the destination; `backup verify \
             {name}` tells whether it is the one on record)"
        )
    } else if destination.publication.owed {
        "publication owed".to_owned()
    } else {
        "catalog credit below the version's seal".to_owned()
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    schema: u32,
    name: &'a str,
    ok: bool,
    reasons: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    size_limit_warnings: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    given_up_heads: &'a [String],
    catalog_format: i64,
    versions: JsonVersions,
    latest: Option<JsonLatest>,
    history: Option<&'a crate::db::sqlite::VersionDetails>,
    oldest_restorable_version: Option<i64>,
    unreadable_paths: Option<JsonPaths>,
    torn_paths: Option<JsonPaths>,
    given_up_paths: Option<JsonPaths>,
    unread_reasons: Option<&'a [crate::db::sqlite::UnreadDiagnostic]>,
    destinations: Vec<JsonDestination<'a>>,
}

#[derive(Serialize)]
struct JsonVersions {
    completed: u64,
    pruned: u64,
}

#[derive(Serialize)]
struct JsonLatest {
    version: i64,
    completed_at: String,
    completed_at_unix: i64,
    age_seconds: i64,
}

/// One destination in the JSON object. Where it holds the latest version
/// nothing is owed there and its chunks were not counted (`held_*` null); with
/// no latest version, or at a destination that is detached or was never
/// enrolled, nothing was counted (all four null).
#[derive(Serialize)]
struct JsonDestination<'a> {
    id: i64,
    label: String,
    kind: &'static str,
    enrolled: bool,
    latest_held_version: Option<i64>,
    latest_sealed_version: Option<i64>,
    holds_latest: bool,
    sealed_latest: bool,
    owed_chunks: Option<u64>,
    owed_bytes: Option<u64>,
    held_chunks: Option<u64>,
    held_bytes: Option<u64>,
    packs: JsonTally,
    unconfirmed_writes: JsonTally,
    conflicts: JsonTally,
    oldest_full_read_unix: Option<i64>,
    packs_never_read: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_age: Option<&'a ReadAge>,
    /// The retention recorded for an S3 destination; null for another
    /// kind and for an S3 destination that inherits the bucket default.
    s3_retention: Option<JsonRetention>,
    catalog: JsonCatalog,
    prune: JsonPrune<'a>,
    capacity: Option<&'a Capacity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_limit: Option<&'a SizeLimit>,
}

#[derive(Serialize)]
struct JsonRetention {
    mode: &'static str,
    days: u32,
}

#[derive(Serialize)]
struct JsonTally {
    count: u64,
    bytes: u64,
}

impl From<Tally> for JsonTally {
    fn from(tally: Tally) -> Self {
        Self {
            count: tally.count,
            bytes: tally.bytes,
        }
    }
}

#[derive(Serialize)]
struct JsonCatalog {
    credited_generation: Option<u64>,
    floor_generation: Option<u64>,
    pending_generation: Option<u64>,
    publication_owed: bool,
    fresh_publication_required: bool,
    recovered_generation: Option<u64>,
}

#[derive(Serialize)]
struct JsonPrune<'a> {
    barrier_pending: bool,
    retiring: JsonTally,
    pending_deletes: u64,
    timed_deletes: u64,
    held_deletes: u64,
    earliest_retry_unix: Option<i64>,
    overdue_deletes: u64,
    other_pending_deletes: u64,
    refused_deletes: u64,
    refusals: &'a [String],
}

impl<'a> JsonDestination<'a> {
    fn of(
        destination: &'a DestinationStatus,
        has_latest: bool,
        capacity: Option<&'a Capacity>,
        read_age: Option<&'a ReadAge>,
        size_limit: Option<&'a SizeLimit>,
    ) -> Self {
        let (owed_chunks, owed_bytes, held_chunks, held_bytes) = match destination.coverage {
            Some(coverage) => (
                Some(coverage.owed_chunks),
                Some(coverage.owed_bytes),
                Some(coverage.held_chunks),
                Some(coverage.held_bytes),
            ),
            None if has_latest && destination.holds_latest && destination.can_hold_records() => {
                (Some(0), Some(0), None, None)
            }
            None => (None, None, None, None),
        };
        let publication = destination.publication;
        Self {
            id: destination.dest_id,
            label: destination.label(),
            kind: destination.kind.tag(),
            enrolled: destination.enrolled,
            latest_held_version: destination.latest_held,
            latest_sealed_version: destination.latest_sealed.map(|sealed| sealed.version),
            holds_latest: destination.holds_latest,
            sealed_latest: destination.sealed_latest,
            owed_chunks,
            owed_bytes,
            held_chunks,
            held_bytes,
            packs: destination.packs.into(),
            unconfirmed_writes: destination.unconfirmed_writes.into(),
            conflicts: destination.conflicts.into(),
            oldest_full_read_unix: destination.oldest_full_read,
            packs_never_read: destination.packs_never_read,
            read_age,
            s3_retention: destination.retention.map(|retention| JsonRetention {
                mode: retention.mode_tag(),
                days: retention.days(),
            }),
            catalog: JsonCatalog {
                credited_generation: publication.credited_gen,
                floor_generation: publication.floor_gen,
                pending_generation: publication.pending_gen,
                publication_owed: publication.owed,
                fresh_publication_required: publication.fresh_required,
                recovered_generation: publication.recovered_gen,
            },
            capacity,
            size_limit,
            prune: JsonPrune {
                barrier_pending: publication.prune_barrier_pending,
                retiring: destination.retiring.into(),
                pending_deletes: destination.deletes.pending,
                timed_deletes: destination.deletes.timed,
                held_deletes: destination.deletes.held,
                earliest_retry_unix: destination.deletes.earliest_retry,
                overdue_deletes: destination.deletes.overdue,
                other_pending_deletes: destination.deletes.pending
                    - destination.deletes.timed
                    - destination.deletes.held,
                refused_deletes: destination.deletes.refused,
                refusals: &destination.deletes.refusals,
            },
        }
    }
}
