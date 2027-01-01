//! Select expired completed versions from a read snapshot.

use crate::db::sqlite::{PruneRecord, SqliteCatalog};
use anyhow::{Context as _, Result, ensure};
use jiff::{Timestamp, tz::TimeZone};
use std::{path::Path, time::Duration};

mod content;
mod delete;
#[cfg(test)]
pub(super) mod fault;
pub(crate) mod give_up_head;
pub(crate) mod guard;
mod heads;
mod line;
mod listed;
mod live;

#[derive(Clone, Copy)]
pub(crate) struct Outlet<'a> {
    pub dest_id: i64,
    pub name: &'a str,
    pub store: &'a crate::storage::Store,
    pub ident: [u8; 16],
    pub seen: u64,
}

pub(crate) struct Context<'a> {
    now: jiff::Timestamp,
    pub recorder: &'a super::write::Recorder,
    pub config_dir: &'a Path,
    pub name: &'a str,
    pub key: &'a crate::format1::text::WriterCredential,
    pub scratch: &'a crate::storage::spool::Scratch,
    prior: Option<&'a dyn Prior>,
    turned_away: TurnedAway,
}

/// The destinations that this prune refused at its start or set aside since,
/// with the reason. For the rest of the prune a publication does not contact
/// them, and a lost pack that is back there gets no credit.
#[derive(Default)]
struct TurnedAway(std::cell::RefCell<Troubles>, std::cell::OnceCell<String>);

impl TurnedAway {
    fn at_the_start(refused: &[preflight::Refused]) -> Self {
        let refused = refused.iter().map(|at| (at.id, at.reason.clone()));
        Self(
            std::cell::RefCell::new(refused.collect()),
            std::cell::OnceCell::new(),
        )
    }

    fn add(&self, id: i64, reason: &str) {
        let mut all = self.0.borrow_mut();
        if all.iter().all(|(at, _)| *at != id) {
            all.push((id, reason.to_owned()));
        }
    }

    fn add_all(&self, troubles: &Troubles) {
        for (id, reason) in troubles {
            self.add(*id, reason);
        }
    }

    fn all(&self) -> Troubles {
        self.0.borrow().clone()
    }
}

/// Why a prune that cannot ask for the words stops after a change of term.
/// The guides say the same.
const EARLIER_TERM: &str = "After a recovery by the founder, run prune once at a terminal with \
     the 24 recovery words: a scheduled prune can stop until then. After recovery or removal of \
     a co-owner, run the backup twice, or prune once at a terminal. An older catalog that is \
     locked, refused or not on record can still need the words";

type Ask<'a> = Box<dyn FnOnce() -> Result<zeroize::Zeroizing<String>> + 'a>;
struct PriorReader<'a> {
    ask: std::cell::RefCell<Option<Ask<'a>>>,
    unlocked: std::cell::OnceCell<super::recipients::Unlocked>,
}
impl<'a> PriorReader<'a> {
    /// Restore a missing writer file first: the words given for it also open
    /// the catalogs of earlier terms.
    fn with_writer(
        lock: &super::lock::CatalogLock,
        name: &str,
        ask: impl FnOnce() -> Result<zeroize::Zeroizing<String>> + 'a,
    ) -> Result<Self> {
        let ask = super::wkey::restored_writer(&lock.read_catalog()?, lock, name, ask)?;
        Ok(Self {
            ask: std::cell::RefCell::new(Some(Box::new(ask))),
            unlocked: std::cell::OnceCell::new(),
        })
    }
}
trait Prior {
    fn read(
        &self,
        catalog: &SqliteCatalog,
        name: &str,
    ) -> Result<super::format1::ReadCredential<'_>>;
}
impl Prior for PriorReader<'_> {
    fn read(
        &self,
        catalog: &SqliteCatalog,
        name: &str,
    ) -> Result<super::format1::ReadCredential<'_>> {
        if self.unlocked.get().is_none() {
            let ask = self.ask.borrow_mut().take().context(EARLIER_TERM)?;
            let phrase = ask().context(EARLIER_TERM)?;
            let key = super::recipients::unlock(
                catalog,
                super::recipients::parse_phrase(&phrase)?,
                name,
            )?;
            self.unlocked
                .set(key)
                .map_err(|_| anyhow::anyhow!("Recipient changed during prune"))?;
        }
        let key = self
            .unlocked
            .get()
            .ok_or_else(|| anyhow::anyhow!("Missing retained catalog credential"))?;
        Ok(match key.credential() {
            super::format1::ReadCredential::Founder(root) => {
                super::format1::ReadCredential::Founder(root)
            }
            _ => super::format1::ReadCredential::Member(&key.root),
        })
    }
}
type Troubles = Vec<(i64, String)>;
#[derive(Debug, Default)]
struct Published {
    reached: Vec<i64>,
    troubles: Troubles,
}
impl Context<'_> {
    fn check_writer(&self) -> Result<()> {
        if let Some(reason) = self.turned_away.1.get() {
            anyhow::bail!("{reason}");
        }
        Ok(())
    }
    /// Turn the destination away where `found` is what stops every deletion
    /// there ([`line::StopsHere`]).
    fn heed<T>(&self, id: i64, found: Result<T>) -> Result<T> {
        if let Err(error) = &found {
            if line::dispute(error) {
                self.turned_away.1.get_or_init(|| format!("{error:#}"));
            } else if error.is::<line::StopsHere>() {
                self.turned_away.add(id, &format!("{error:#}"));
            }
        }
        found
    }

    /// What a destination refused is its own trouble: the caller keeps the
    /// deletes there and goes on elsewhere. The destinations this prune
    /// turned away before are neither written to nor told again.
    async fn publish(&self, compact: bool) -> Result<Published> {
        use super::format1::{self, PublicationStatus};
        self.check_writer()?;
        let catalog = self.recorder.call(|db| Ok(db.clone())).await?;
        let before = self.turned_away.all();
        let turned_away = before
            .iter()
            .map(|(id, reason)| (*id, PublicationStatus::Refused(reason.clone())))
            .collect();
        let report = Box::pin(format1::publish_beside(
            &catalog,
            self.recorder.lock.clone(),
            compact,
            turned_away,
        ))
        .await?;
        // Publication records a later writer even when it returns a
        // per-destination refusal instead of an error.
        catalog.prune_writer()?;
        for (id, notice) in report.notices {
            tracing::warn!(destination = id, "{notice}");
        }
        let mut outcome = Published::default();
        for (id, status) in report.destinations {
            if before.iter().any(|(at, _)| *at == id) {
                continue;
            }
            match status {
                PublicationStatus::Acknowledged { .. } => outcome.reached.push(id),
                PublicationStatus::Pending(reason) | PublicationStatus::Refused(reason) => {
                    outcome.troubles.push((id, reason));
                }
                PublicationStatus::Away => {
                    outcome.troubles.push((id, "Destination is away".into()));
                }
            }
        }
        Ok(outcome)
    }
}

mod packs;
mod preflight;
#[cfg(test)]
pub(crate) mod r2_testing;
mod repack;
mod sweep;
#[cfg(test)]
mod testing;

pub(crate) use crate::db::sqlite::RepackLimits;
pub(crate) use live::{DestinationSummary, Event, Request, Summary, abandon, run};

#[cfg(test)]
use heads::HeadCleanupReport;
#[cfg(test)]
use sweep::{CatalogSweepReport, sweep_catalog_objects};
#[cfg(test)]
mod tests_retention;

#[cfg(test)]
async fn publish_barriers(publisher: &Context<'_>, outlets: &[Outlet<'_>]) -> Result<Published> {
    live::publish_barriers(publisher, outlets, &mut 3).await
}

#[cfg(test)]
async fn remove_old_heads(
    publisher: &Context<'_>,
    outlets: &[Outlet<'_>],
) -> Result<Vec<HeadCleanupReport>> {
    let mut reports = heads::remove_old_heads(publisher, outlets, &[]).await;
    if reports.iter().any(|r| {
        r.reason
            .as_deref()
            .is_some_and(|r| r.contains("witness gap"))
    }) {
        publish_barriers(publisher, outlets).await?;
        reports = heads::remove_old_heads(publisher, outlets, &[]).await;
    }
    Ok(reports)
}

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// The union of the enabled retention rules.
#[derive(Debug, Default)]
pub struct Retention {
    pub last: u64,
    pub hourly: u64,
    pub daily: u64,
    pub weekly: u64,
    pub monthly: u64,
    pub yearly: u64,
    pub within: Option<Duration>,
    pub keep_versions: Vec<i64>,
}

pub(crate) fn open_catalog(config: &Path, name: &str) -> Result<SqliteCatalog> {
    let path = config.join(format!("{name}.db"));
    ensure!(
        path.try_exists()?,
        "No backup named \"{name}\" found. Create a new backup first."
    );
    SqliteCatalog::open_to_read(&path)
}

/// Root and foreign readers always preview outside the configuration.
pub(crate) fn preview_scratch(db: &Path) -> Result<super::scratch::Temporary> {
    use std::io::{Error, ErrorKind};
    let config = db
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Catalog has no directory"))?;
    if !rustix::process::geteuid().is_root() && super::ownership::owns(db)? {
        match super::scratch::scratch(config) {
            Ok((directory, _)) => return Ok(super::scratch::Temporary(directory)),
            Err(err)
                if err.downcast_ref::<Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                    )
                }) => {}
            Err(err) => return Err(err),
        }
    }
    let base = super::ownership::ReaderBase::external(config, std::env::temp_dir())?;
    Ok(super::scratch::Temporary(base.scratch()?.0))
}

#[cfg(test)]
fn preview(
    catalog: &SqliteCatalog,
    policy: &Retention,
    now: Timestamp,
    emit: impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let scratch = tempfile::tempdir()?;
    preview_with_limits(
        catalog,
        scratch.path(),
        policy,
        &RepackLimits::default(),
        now,
        emit,
    )
}

pub(crate) fn preview_with_limits(
    catalog: &SqliteCatalog,
    scratch: &Path,
    policy: &Retention,
    limits: &RepackLimits,
    now: Timestamp,
    emit: impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut selection = Selection::new(policy, now);
    catalog.preview_prune(
        scratch,
        selection.active().then_some(limits),
        &policy.keep_versions,
        |id, time, latest| selection.keep_version(id, time, latest),
        emit,
    )
}

#[cfg(test)]
fn mark(
    catalog: &SqliteCatalog,
    scratch: &Path,
    policy: &Retention,
    now: Timestamp,
) -> Result<Option<crate::db::sqlite::RetentionMark>> {
    let mut selection = Selection::new(policy, now);
    if !selection.active() {
        return Ok(None);
    }
    catalog
        .mark_retention(scratch, |id, completed_at, latest| {
            selection.keep_version(id, completed_at, latest)
        })
        .map(Some)
}

#[derive(Clone, Copy)]
enum Bucket {
    Hour,
    Day,
    Week,
    Month,
    Year,
}

impl Bucket {
    fn at(self, seconds: i64) -> Result<i64> {
        let days = seconds.div_euclid(86_400);
        Ok(match self {
            Self::Hour => seconds.div_euclid(3_600),
            Self::Day => days,
            // The epoch is a Thursday. ISO weeks begin on Monday,
            // including the week that straddles a calendar year.
            Self::Week => (days + 3).div_euclid(7),
            Self::Month | Self::Year => {
                let utc = TimeZone::UTC.to_datetime(Timestamp::from_second(seconds)?);
                let year = i64::from(utc.year());
                match self {
                    Self::Month => year * 12 + i64::from(utc.month()),
                    _ => year,
                }
            }
        })
    }
}

struct BucketLimit {
    unit: Bucket,
    remaining: u64,
    previous: Option<i64>,
}

impl BucketLimit {
    fn new(unit: Bucket, remaining: u64) -> Self {
        Self {
            unit,
            remaining,
            previous: None,
        }
    }

    fn take(&mut self, completed_at: i64) -> Result<bool> {
        if self.remaining == 0 {
            return Ok(false);
        }
        let bucket = self.unit.at(completed_at)?;
        // The input is newest first, so each occupied bucket is contiguous.
        if self.previous == Some(bucket) {
            return Ok(false);
        }
        self.previous = Some(bucket);
        self.remaining -= 1;
        Ok(true)
    }
}

struct Selection {
    last: u64,
    buckets: [BucketLimit; 5],
    cutoff: Option<i128>,
    keep_versions: Vec<i64>,
}

impl Selection {
    fn new(policy: &Retention, now: Timestamp) -> Self {
        Self {
            last: policy.last,
            keep_versions: policy.keep_versions.clone(),
            buckets: [
                BucketLimit::new(Bucket::Hour, policy.hourly),
                BucketLimit::new(Bucket::Day, policy.daily),
                BucketLimit::new(Bucket::Week, policy.weekly),
                BucketLimit::new(Bucket::Month, policy.monthly),
                BucketLimit::new(Bucket::Year, policy.yearly),
            ],
            cutoff: policy.within.map(|within| {
                now.as_nanosecond()
                    - i128::from(within.as_secs()) * NANOS_PER_SECOND
                    - i128::from(within.subsec_nanos())
            }),
        }
    }

    fn active(&self) -> bool {
        self.last > 0 || self.cutoff.is_some() || self.buckets.iter().any(|b| b.remaining > 0)
    }

    fn keep_version(&mut self, id: i64, completed_at: i64, latest: bool) -> Result<bool> {
        Ok(self.keep(completed_at, latest)? || self.keep_versions.contains(&id))
    }

    fn keep(&mut self, completed_at: i64, latest: bool) -> Result<bool> {
        let within = self
            .cutoff
            .is_some_and(|cutoff| i128::from(completed_at) * NANOS_PER_SECOND >= cutoff);
        let mut keep = latest || self.last > 0 || within;
        self.last = self.last.saturating_sub(1);
        // Every rule advances even when another already keeps this version.
        for bucket in &mut self.buckets {
            keep |= bucket.take(completed_at)?;
        }
        Ok(keep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dry_run_keeps_its_scratch_in_the_configuration_directory() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let config = tempfile::tempdir()?;
        let db = config.path().join("t.db");
        std::fs::write(&db, "")?;
        let scratch = preview_scratch(&db)?;
        let system = std::env::temp_dir();
        let expected = if rustix::process::geteuid().is_root() {
            &system
        } else {
            config.path()
        };
        assert_eq!(scratch.path().parent(), Some(expected));
        assert_eq!(
            scratch.path().metadata()?.permissions().mode() & 0o777,
            0o700
        );
        let name = scratch.path().file_name().and_then(|name| name.to_str());
        assert!(name.is_some_and(|name| name.starts_with(".backup-scratch-")));
        let place = scratch.path().to_path_buf();
        drop(scratch);
        assert!(!place.try_exists()?);

        // A configuration directory that cannot be written still gets a
        // preview: the scratch then goes to the system's directory.
        std::fs::set_permissions(config.path(), std::fs::Permissions::from_mode(0o500))?;
        let elsewhere = preview_scratch(&db)?;
        assert_eq!(
            elsewhere.path().metadata()?.permissions().mode() & 0o777,
            0o700
        );
        let fell_back = elsewhere.path().parent() != Some(config.path());
        drop(elsewhere);
        std::fs::set_permissions(config.path(), std::fs::Permissions::from_mode(0o700))?;
        assert!(fell_back);
        Ok(())
    }
    use rusqlite::Connection;

    fn kept(policy: &Retention) -> Result<Vec<i64>> {
        let mut selection = Selection::new(policy, "2021-01-04T02:00:00Z".parse()?);
        let mut kept = Vec::new();
        for (id, time) in [
            (9, "2021-01-04T01:01:00Z"),
            (8, "2021-01-04T01:00:00Z"),
            (7, "2021-01-04T00:59:00Z"),
            (6, "2021-01-04T01:59:00+02:00"),
            (5, "2021-01-01T00:01:00Z"),
            (4, "2020-12-31T23:59:00Z"),
            (3, "2020-12-20T00:00:00Z"),
            (2, "2020-10-01T00:00:00Z"),
            (1, "2018-12-01T00:00:00Z"),
        ] {
            if selection.keep(time.parse::<Timestamp>()?.as_second(), id == 9)? {
                kept.push(id);
            }
        }
        Ok(kept)
    }

    #[test]
    fn prune_calendar_rules_count_occupied_utc_buckets() -> Result<()> {
        let base = Retention::default;
        assert_eq!(kept(&Retention { last: 2, ..base() })?, [9, 8]);
        assert_eq!(
            kept(&Retention {
                hourly: 2,
                ..base()
            })?,
            [9, 7]
        );
        assert_eq!(kept(&Retention { daily: 2, ..base() })?, [9, 6]);
        assert_eq!(
            kept(&Retention {
                weekly: 3,
                ..base()
            })?,
            [9, 6, 3]
        );
        assert_eq!(
            kept(&Retention {
                monthly: 3,
                ..base()
            })?,
            [9, 4, 2]
        );
        assert_eq!(
            kept(&Retention {
                yearly: 3,
                ..base()
            })?,
            [9, 4, 1]
        );
        Ok(())
    }

    #[test]
    fn prune_rules_form_a_union_and_each_counts_overlaps() -> Result<()> {
        assert_eq!(
            kept(&Retention {
                last: 2,
                hourly: 2,
                weekly: 3,
                yearly: 3,
                within: Some(Duration::from_hours(74)),
                ..Retention::default()
            })?,
            [9, 8, 7, 6, 5, 4, 3, 1]
        );
        Ok(())
    }

    #[test]
    fn prune_keep_within_includes_the_cutoff_and_future() -> Result<()> {
        let mut selection = Selection::new(
            &Retention {
                within: Some(Duration::from_secs(60)),
                ..Retention::default()
            },
            Timestamp::from_second(100)?,
        );
        assert!(selection.keep(101, false)?);
        assert!(selection.keep(40, false)?);
        assert!(!selection.keep(39, false)?);
        let mut selection = Selection::new(
            &Retention {
                within: Some(Duration::from_secs(u64::MAX)),
                ..Retention::default()
            },
            Timestamp::from_second(100)?,
        );
        assert!(selection.keep(i64::MIN, false)?);
        Ok(())
    }

    #[test]
    fn prune_preview_applies_each_retention_rule_on_its_own() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("t.db");
        let _catalog = SqliteCatalog::initialize(&path)?;
        let conn = Connection::open(&path)?;
        let now: Timestamp = "2024-03-06T10:30:00Z".parse()?;
        for (id, time) in [
            (1, "2023-12-03T20:00:00Z"),
            (2, "2024-02-18T20:00:00Z"),
            (3, "2024-03-05T22:00:00Z"),
            (4, "2024-03-06T08:00:00Z"),
            (5, "2024-03-06T10:00:00Z"),
            (6, "2024-03-06T10:15:00Z"),
            (7, "2023-12-02T20:00:00Z"),
        ] {
            let time: Timestamp = time.parse()?;
            conn.execute(
                "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
                 VALUES (?1, ?2, ?2, ?2, 1, 1, 'linux')",
                (id, time.as_second()),
            )?;
        }
        let catalog = open_catalog(dir.path(), "t")?;
        for (policy, expected) in [
            (
                Retention {
                    last: 2,
                    ..Retention::default()
                },
                &[4, 3, 2, 1][..],
            ),
            (
                Retention {
                    hourly: 2,
                    ..Retention::default()
                },
                &[5, 3, 2, 1][..],
            ),
            (
                Retention {
                    daily: 2,
                    ..Retention::default()
                },
                &[5, 4, 2, 1][..],
            ),
            (
                Retention {
                    weekly: 2,
                    ..Retention::default()
                },
                &[5, 4, 3, 1][..],
            ),
            (
                Retention {
                    monthly: 2,
                    ..Retention::default()
                },
                &[5, 4, 3, 1][..],
            ),
            (
                Retention {
                    yearly: 2,
                    ..Retention::default()
                },
                &[5, 4, 3, 2][..],
            ),
            (
                Retention {
                    within: Some(Duration::from_mins(30)),
                    ..Retention::default()
                },
                &[4, 3, 2, 1][..],
            ),
        ] {
            let mut expired = Vec::new();
            preview(&catalog, &policy, now, |record| {
                if let PruneRecord::Version { id, .. } = record {
                    expired.push(id);
                }
                Ok(())
            })?;
            assert_eq!(expired, expected, "{policy:?}");
        }
        Ok(())
    }

    #[test]
    fn prune_preview_orders_ties_and_protects_latest_id_after_clock_rollback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("t.db");
        let _catalog = SqliteCatalog::initialize(&path)?;
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1000, 500, 500, 1, 1, 'linux'), (2, 200, 900, 900, 1, 1, 'linux'), (3, 100, 900, 900, 1, 1, 'linux'),
                    (4, 50, 100, 100, 1, 1, 'linux'), (5, 2000, NULL, NULL, 1, 1, 'linux');",
        )?;
        let expired = |policy: &Retention| -> Result<Vec<(i64, i64)>> {
            let mut expired = Vec::new();
            preview(
                &open_catalog(dir.path(), "t")?,
                policy,
                Timestamp::UNIX_EPOCH,
                |row| {
                    if let PruneRecord::Version {
                        id, completed_at, ..
                    } = row
                    {
                        expired.push((id, completed_at));
                    }
                    Ok(())
                },
            )?;
            Ok(expired)
        };
        assert_eq!(expired(&Retention::default())?, []);
        assert_eq!(
            expired(&Retention {
                last: 1,
                ..Retention::default()
            })?,
            [(2, 900), (1, 500)]
        );
        conn.execute("UPDATE Versions SET completed_at = NULL", [])?;
        assert_eq!(
            expired(&Retention {
                last: 1,
                ..Retention::default()
            })?,
            []
        );
        Ok(())
    }
}
