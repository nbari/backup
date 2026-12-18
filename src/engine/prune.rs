//! Select expired completed versions from a read snapshot.

use crate::db::sqlite::{PruneRecord, SqliteCatalog};
use anyhow::{Result, ensure};
use jiff::{Timestamp, tz::TimeZone};
use std::{path::Path, time::Duration};

/// Advance each admitted marker until its older retained head covers the
/// retirement and kept seal threshold. A healthy marker needs at most two
/// publications after its baseline.
#[cfg(test)]
#[allow(dead_code)] // The live command still stops after preflight.
pub(crate) async fn publish_barriers(
    publisher: &crate::engine::publish::Publisher<'_>,
    outlets: &[crate::engine::publish::Outlet<'_>],
) -> Result<crate::engine::publish::Published> {
    let mut total = crate::engine::publish::Published::default();
    for _ in 0..3 {
        let mut waiting = Vec::new();
        for outlet in outlets {
            let id = outlet.dest_id;
            let retained = publisher
                .recorder
                .call(move |catalog| catalog.retained_closures(id))
                .await?;
            for witness in retained.into_iter().filter(|at| at.valid) {
                match crate::engine::publish::credited_closure(
                    (publisher.config_dir, publisher.name),
                    publisher.scratch,
                    witness.publication,
                )
                .await
                {
                    crate::engine::publish::Evidence::Valid(_) => {}
                    crate::engine::publish::Evidence::Lost => {
                        let generation = witness.publication.generation;
                        publisher
                            .recorder
                            .call(move |catalog| catalog.invalidate_retained(id, generation))
                            .await?;
                    }
                    crate::engine::publish::Evidence::Unread(err) => return Err(err),
                }
            }
            if !publisher
                .recorder
                .call(move |catalog| catalog.prune_barrier_met(id))
                .await?
            {
                waiting.push(id);
            }
        }
        if waiting.is_empty() {
            break;
        }
        let selected: Vec<_> = outlets
            .iter()
            .filter(|outlet| waiting.contains(&outlet.dest_id))
            .map(|outlet| crate::engine::publish::Outlet {
                dest_id: outlet.dest_id,
                name: outlet.name,
                store: outlet.store,
                ident: outlet.ident,
                seen: outlet.seen,
            })
            .collect();
        let result = crate::engine::publish::publish(publisher, &selected).await?;
        if result.reached.is_empty() {
            total.troubles.extend(result.troubles);
            break;
        }
        total.reached.extend(result.reached);
        total.troubles.extend(result.troubles);
    }
    Ok(total)
}

#[allow(dead_code)] // Prune still refuses after preflight; later work wires dispatch.
pub(crate) mod delete;
#[cfg(test)]
mod heads;
#[cfg(test)]
pub(crate) mod packs;
#[cfg(test)]
pub(crate) use heads::{HeadCleanupReport, remove_old_heads};
#[cfg(test)]
mod sweep;
#[cfg(test)]
#[allow(unused_imports)] // The live command stops after preflight.
pub(crate) use sweep::{CatalogSweepReport, sweep_catalog_objects};
pub(crate) mod preflight;

#[cfg(test)]
mod tests_retention;

#[cfg(test)]
mod repack;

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
}

pub(crate) fn open_catalog(config: &Path, name: &str) -> Result<SqliteCatalog> {
    let path = config.join(format!("{name}.db"));
    ensure!(
        path.try_exists()?,
        "No backup named \"{name}\" found. Create a new backup first."
    );
    SqliteCatalog::open_to_read(&path)
}

pub(crate) fn preview(
    catalog: &SqliteCatalog,
    policy: &Retention,
    now: Timestamp,
    mut emit: impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut selection = Selection::new(policy, now);
    catalog.visit_prune_snapshot(selection.active(), |record| {
        if let PruneRecord::Version {
            completed_at,
            latest,
            ..
        } = record
            && selection.keep(completed_at, latest)?
        {
            return Ok(());
        }
        emit(record)
    })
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
        .mark_retention(scratch, |completed_at, latest| {
            selection.keep(completed_at, latest)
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
}

impl Selection {
    fn new(policy: &Retention, now: Timestamp) -> Self {
        Self {
            last: policy.last,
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
                "INSERT INTO Versions (version_id, timestamp, completed_at, needs_gen)
                 VALUES (?1, ?2, ?2, 1)",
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
            "INSERT INTO Versions (version_id, timestamp, completed_at, needs_gen)
             VALUES (1, 1000, 500, 1), (2, 200, 900, 1), (3, 100, 900, 1),
                    (4, 50, 100, 1), (5, 2000, NULL, 1);",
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
