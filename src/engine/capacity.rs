//! Advisory space observations. They never grant coverage or authorize removal.

use crate::{
    storage::{
        DestinationKind,
        local::{LocalStore, Shortage},
        space::DiskSpace,
    },
    utils::format::escaped_text,
};
use anyhow::Result;
use indicatif::BinaryBytes;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

pub(crate) const SHORTAGE_SUFFIX: &str = ".shortage";
pub(super) const PROBE_LIMIT: Duration = Duration::from_secs(2);
const MAX_PERCENT_THRESHOLD: u64 = 50 * 1024 * 1024 * 1024;
pub(crate) const S3_SCOPE: &str = "Counts recorded pack copies, acknowledged manifests and recorded catalog pieces once per object, minimum head sizes and the marker. Extra head bytes, unconfirmed and untracked objects, other backups, older S3 object versions and uploads in progress are excluded.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Pressure {
    Unknown,
    Unbounded,
    Ok,
    Low,
    LimitReached,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Capacity {
    pub used_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub threshold_bytes: Option<u64>,
    pub growth_bytes: Option<u64>,
    pub estimated_runs_left: Option<u64>,
    pub pressure: Pressure,
    pub shortage: Option<Shortage>,
}

impl Capacity {
    pub fn disk(
        space: Option<DiskSpace>,
        growth_bytes: Option<u64>,
        shortage: Option<Shortage>,
    ) -> Self {
        let space = space.filter(|_| !shortage.is_some_and(|value| value.quota));
        let threshold = space.map(|space| {
            space
                .total
                .div_ceil(10)
                .min(MAX_PERCENT_THRESHOLD)
                .max(growth_bytes.unwrap_or(0).saturating_mul(10))
        });
        let available = space.map(|space| space.available);
        let pressure = match (shortage, available.zip(threshold)) {
            (Some(_), _) => Pressure::Low,
            (_, Some((left, threshold))) if left < threshold => Pressure::Low,
            (_, Some(_)) => Pressure::Ok,
            _ => Pressure::Unknown,
        };
        Self {
            used_bytes: space.map(|space| space.used),
            available_bytes: available,
            total_bytes: space.map(|space| space.total),
            threshold_bytes: threshold,
            growth_bytes,
            estimated_runs_left: shortage
                .is_none()
                .then(|| runs_left(available, growth_bytes))
                .flatten(),
            pressure,
            shortage,
        }
    }

    pub fn s3(used: Option<u64>, growth_bytes: Option<u64>, limit: Option<u64>) -> Self {
        let threshold = limit.map(|limit| limit - limit / 5);
        let available = used
            .zip(limit)
            .map(|(used, limit)| limit.saturating_sub(used));
        let pressure = match (used, limit, threshold) {
            (None, ..) => Pressure::Unknown,
            (_, None, _) => Pressure::Unbounded,
            (Some(used), Some(limit), _) if used >= limit => Pressure::LimitReached,
            (Some(used), _, Some(threshold)) if used >= threshold => Pressure::Low,
            _ => Pressure::Ok,
        };
        Self {
            used_bytes: used,
            available_bytes: available,
            total_bytes: limit,
            threshold_bytes: threshold,
            growth_bytes,
            estimated_runs_left: runs_left(available, growth_bytes),
            pressure,
            shortage: None,
        }
    }

    pub fn warning(&self, name: &str, label: &str, kind: DestinationKind) -> Option<String> {
        let severity = match self.pressure {
            Pressure::Low => "running low on space",
            Pressure::LimitReached => "at or above the S3 limit",
            _ => return None,
        };
        let disk = kind == DestinationKind::Filesystem;
        let used = bytes(self.used_bytes);
        let left = bytes(self.available_bytes);
        let scope = if disk {
            "filesystem"
        } else {
            "recorded S3 objects"
        };
        let estimate = self.estimated_runs_left.map_or_else(String::new, |runs| {
            format!(" About {runs} more run(s) at the estimated growth rate.")
        });
        let shortfall = self.shortage.map_or_else(String::new, |shortage| {
            let needed = shortage.missing_bytes.map_or_else(
                || "Shortfall unknown.".to_owned(),
                |missing| format!("At least {} more needed.", BinaryBytes(missing)),
            );
            format!(
                " A {} object did not fit. {needed}",
                BinaryBytes(shortage.object_bytes)
            )
        });
        let exclusions = if disk {
            " Quota availability is unknown."
        } else {
            S3_SCOPE
        };
        Some(format!(
            "Warning: {} is {severity} ({scope}: {used} used, {left} left).{shortfall}{estimate} {} A person can add space, add another destination, or look at old versions with `backup prune {name} --dry-run` and a keep rule.",
            escaped_text(label),
            exclusions.trim_start(),
        ))
    }

    pub fn text(&self, kind: DestinationKind) -> String {
        let (used, available, written) = (
            bytes(self.used_bytes),
            bytes(self.available_bytes),
            bytes(self.growth_bytes),
        );
        let estimate = self.estimated_runs_left.map_or_else(String::new, |runs| {
            format!(" (about {runs} more run(s) at this rate)")
        });
        if kind == DestinationKind::S3 && self.total_bytes.is_none() {
            format!("{used} recorded, estimated growth {written} per run")
        } else {
            format!("{used} used, {available} left, estimated growth {written} per run{estimate}")
        }
    }
}

fn bytes(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".into(), |bytes| BinaryBytes(bytes).to_string())
}

fn runs_left(left: Option<u64>, growth: Option<u64>) -> Option<u64> {
    left?.checked_div(growth?).filter(|&runs| runs < 100)
}

pub(crate) fn limits(
    requested: &[(i64, u64)],
    destinations: impl IntoIterator<Item = (i64, DestinationKind)>,
) -> (BTreeMap<i64, u64>, Vec<String>) {
    let known: BTreeMap<_, _> = destinations.into_iter().collect();
    let mut limits = BTreeMap::new();
    let mut warnings = Vec::new();
    for &(id, limit) in requested {
        if known.get(&id) == Some(&DestinationKind::S3) {
            limits.insert(id, limit);
        } else {
            warnings.push(format!(
                "Destination {id} is not a configured S3 destination"
            ));
        }
    }
    (limits, warnings)
}

/// The limit saved for a destination with `edit --size-limit`, which only
/// warns, and what is on record there.
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct SizeLimit {
    pub(crate) bytes: u64,
    pub(crate) used_bytes: u64,
}

impl SizeLimit {
    pub(crate) fn text(self) -> String {
        format!(
            "{} ({} on record)",
            BinaryBytes(self.bytes),
            BinaryBytes(self.used_bytes)
        )
    }

    fn is_near(self) -> bool {
        self.used_bytes >= self.bytes - self.bytes / 5
    }
}

/// The saved limits by destination, and the warnings of those that are near
/// or reached.
pub(crate) fn configured_limits(
    saved: anyhow::Result<Vec<crate::db::sqlite::SavedLimit>>,
) -> (BTreeMap<i64, SizeLimit>, Vec<String>) {
    let saved = match saved {
        Ok(saved) => saved,
        Err(err) => {
            let warning = format!("Could not check configured destination size limits ({err:#})");
            return (BTreeMap::new(), vec![warning]);
        }
    };
    let mut limits = BTreeMap::new();
    let mut warnings = Vec::new();
    for site in saved {
        let limit = SizeLimit {
            bytes: site.bytes,
            used_bytes: site.used_bytes,
        };
        if limit.is_near() {
            warnings.push(format!(
                "{} has {} of its {} size limit on record",
                site.label,
                BinaryBytes(limit.used_bytes),
                BinaryBytes(limit.bytes),
            ));
        }
        limits.insert(site.dest_id, limit);
    }
    (limits, warnings)
}

pub(crate) type DiskSpaces = BTreeMap<i64, DiskSpace>;

pub(crate) struct DiskProbe {
    pub id: i64,
    pub store: LocalStore,
    pub ident: [u8; 16],
}

#[cfg(test)]
pub(crate) type TestProbe = std::sync::Arc<dyn Fn(i64) -> Option<DiskSpace> + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_PROBE: TestProbe;
}

pub(crate) fn disk_spaces(disks: Vec<DiskProbe>) -> DiskSpaces {
    #[cfg(test)]
    let substitute = TEST_PROBE.try_with(Clone::clone).ok();
    probe_disks(disks.into_iter().map(|disk| {
        #[cfg(test)]
        let substitute = substitute.clone();
        (disk.id, move || {
            #[cfg(test)]
            if let Some(probe) = substitute {
                return probe(disk.id);
            }
            disk.store.space(Some(disk.ident))
        })
    }))
}

/// Use detached OS threads so a blocked filesystem call cannot keep the
/// command or the async runtime alive. Each worker owns only its probe input.
fn probe_disks<F>(disks: impl IntoIterator<Item = (i64, F)>) -> DiskSpaces
where
    F: FnOnce() -> Option<DiskSpace> + Send + 'static,
{
    let deadline = Instant::now() + PROBE_LIMIT;
    let (send, receive) = mpsc::channel();
    for (id, probe) in disks {
        let send = send.clone();
        let _ = std::thread::Builder::new()
            .name("backup-space".into())
            .spawn(move || {
                if let Some(space) = probe() {
                    let _ = send.send((id, space));
                }
            });
    }
    drop(send);
    let mut spaces = BTreeMap::new();
    while let Ok((id, space)) =
        receive.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        spaces.insert(id, space);
        if Instant::now() >= deadline {
            break;
        }
    }
    spaces
}

pub(crate) fn disk_growth(
    spaces: &DiskSpaces,
    growth: impl IntoIterator<Item = (i64, Option<u64>)>,
) -> BTreeMap<i128, u64> {
    let mut devices = BTreeMap::<i128, u64>::new();
    for (id, written) in growth {
        if let Some((space, written)) = spaces.get(&id).zip(written) {
            let total = devices.entry(space.device).or_default();
            *total = total.saturating_add(written);
        }
    }
    devices
}

/// Last observed write shortages, keyed by destination marker. This local
/// advisory receipt is updated under the run lock and never grants credit.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Shortages(BTreeMap<String, Shortage>);

impl Shortages {
    fn path(config: &Path, name: &str) -> PathBuf {
        config.join(format!(".{name}{SHORTAGE_SUFFIX}"))
    }

    pub fn read(config: &Path, name: &str) -> Self {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Self::path(config, name))
            .ok()
            .filter(|file| file.metadata().is_ok_and(|metadata| metadata.is_file()))
            .and_then(|file| serde_json::from_reader(file.take(1024 * 1024)).ok())
            .unwrap_or_default()
    }

    pub fn write(&self, config: &Path, name: &str) -> Result<()> {
        let mut tmp = tempfile::Builder::new()
            .prefix(crate::engine::scratch::SCRATCH_PREFIX)
            .tempfile_in(config)?;
        serde_json::to_writer(&mut tmp, self)?;
        tmp.flush()?;
        tmp.persist(Self::path(config, name))?;
        Ok(())
    }

    pub fn get(&self, ident: [u8; 16], space: Option<DiskSpace>) -> Option<Shortage> {
        let shortage = *self.0.get(&hex::encode(ident))?;
        if !shortage.quota && space.is_some_and(|space| space.available >= shortage.object_bytes) {
            return None;
        }
        Some(with_shortfall(shortage, space))
    }

    pub fn update(&mut self, ident: [u8; 16], value: Option<Shortage>) -> bool {
        let ident = hex::encode(ident);
        match value {
            Some(value) => self.0.insert(ident, value) != Some(value),
            None => self.0.remove(&ident).is_some(),
        }
    }
}

pub(crate) fn with_shortfall(mut shortage: Shortage, space: Option<DiskSpace>) -> Shortage {
    if !shortage.quota
        && let Some(space) = space
    {
        shortage.missing_bytes = shortage
            .object_bytes
            .checked_sub(space.available)
            .filter(|&bytes| bytes > 0);
    }
    shortage
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(available: u64, written: Option<u64>) -> Capacity {
        Capacity::disk(
            Some(DiskSpace {
                device: 1,
                total: 1001,
                used: 1001 - available,
                available,
            }),
            written,
            None,
        )
    }

    #[test]
    fn disk_warns_below_the_larger_threshold() {
        assert_eq!(disk(101, Some(1)).pressure, Pressure::Ok);
        assert_eq!(disk(100, Some(1)).pressure, Pressure::Low);
        assert_eq!(disk(199, Some(20)).pressure, Pressure::Low);
        assert_eq!(disk(200, Some(20)).pressure, Pressure::Ok);
        assert_eq!(disk(200, Some(20)).estimated_runs_left, Some(10));
        assert_eq!(disk(99, Some(0)).estimated_runs_left, None);
        assert_eq!(disk(99, None).pressure, Pressure::Low);
        assert_eq!(
            Capacity::disk(None, Some(20), None).pressure,
            Pressure::Unknown
        );
    }

    #[test]
    fn s3_reaches_both_thresholds_without_overflow() {
        let at = |used| Capacity::s3(Some(used), Some(2), Some(101));
        assert_eq!(at(80).pressure, Pressure::Ok);
        assert_eq!(at(81).pressure, Pressure::Low);
        assert_eq!(at(81).estimated_runs_left, Some(10));
        assert_eq!(at(101).pressure, Pressure::LimitReached);
        assert_eq!(at(105).available_bytes, Some(0));
        assert_eq!(
            Capacity::s3(Some(u64::MAX), None, Some(u64::MAX)).pressure,
            Pressure::LimitReached
        );
        assert_eq!(
            Capacity::s3(Some(5), None, None).pressure,
            Pressure::Unbounded
        );
        assert_eq!(
            Capacity::s3(None, None, Some(10)).pressure,
            Pressure::Unknown
        );
    }

    #[test]
    fn a_shortage_suppresses_the_estimate_and_survives_until_the_disk_has_room() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = [1; 16];
        let space = DiskSpace {
            device: 1,
            total: 1000,
            used: 850,
            available: 150,
        };
        let shortage = Shortage {
            quota: false,
            object_bytes: 200,
            missing_bytes: None,
        };
        let shortage = with_shortfall(shortage, Some(space));
        let capacity = Capacity::disk(Some(space), Some(2), Some(shortage));
        assert_eq!(capacity.pressure, Pressure::Low);
        assert_eq!(capacity.estimated_runs_left, None);
        assert_eq!(shortage.missing_bytes, Some(50));
        let warning = capacity
            .warning("t", "disk", DestinationKind::Filesystem)
            .unwrap_or_default();
        assert!(warning.contains("A 200 B object did not fit."), "{warning}");
        assert!(warning.contains("At least 50 B more needed."), "{warning}");

        let mut saved = Shortages::default();
        assert!(saved.update(marker, Some(shortage)));
        saved.write(dir.path(), "t")?;
        let saved = Shortages::read(dir.path(), "t");
        assert_eq!(saved.get(marker, Some(space)), Some(shortage));
        assert_eq!(saved.get([2; 16], Some(space)), None);
        assert_eq!(
            saved
                .get(
                    marker,
                    Some(DiskSpace {
                        available: 199,
                        ..space
                    })
                )
                .and_then(|s| s.missing_bytes),
            Some(1)
        );
        assert_eq!(
            saved.get(
                marker,
                Some(DiskSpace {
                    available: 200,
                    ..space
                })
            ),
            None
        );
        assert_eq!(saved.get(marker, None), Some(shortage));
        Ok(())
    }

    #[test]
    fn large_disks_cap_the_percentage_threshold_and_hide_long_estimates() {
        let total = 1024_u64.pow(4);
        let space = DiskSpace {
            device: 1,
            total,
            used: total - total / 11,
            available: total / 11,
        };
        let at = Capacity::disk(Some(space), Some(1_000_000), None);
        assert_eq!(at.pressure, Pressure::Ok);
        assert_eq!(at.threshold_bytes, Some(MAX_PERCENT_THRESHOLD));
        assert_eq!(at.estimated_runs_left, None);
        assert_eq!(disk(100, Some(1)).estimated_runs_left, None);
        assert_eq!(disk(99, Some(1)).estimated_runs_left, Some(99));
    }

    #[test]
    fn growth_shares_one_filesystem_and_keeps_other_devices_separate() {
        let space = DiskSpace {
            device: 1,
            total: 1000,
            used: 850,
            available: 150,
        };
        let spaces = BTreeMap::from([
            (1, space),
            (2, space),
            (3, DiskSpace { device: 2, ..space }),
        ]);
        let growth = disk_growth(
            &spaces,
            [(1, Some(7)), (2, Some(9)), (3, Some(20)), (4, Some(99))],
        );
        assert_eq!(growth, BTreeMap::from([(1, 16), (2, 20)]));
        assert_eq!(
            Capacity::disk(Some(space), growth.get(&1).copied(), None).pressure,
            Pressure::Low
        );
    }

    #[test]
    fn blocked_space_probes_share_one_deadline_and_do_not_hide_a_healthy_disk() {
        let started = Instant::now();
        let space = DiskSpace {
            device: 1,
            total: 1000,
            used: 850,
            available: 150,
        };
        let (release, blocked) = mpsc::channel::<()>();
        let blocked = std::sync::Arc::new(std::sync::Mutex::new(blocked));
        let spaces = probe_disks((1..=3).map(|id| {
            let blocked = blocked.clone();
            (id, move || {
                if id < 3 {
                    let _ = blocked.lock().ok()?.recv();
                }
                Some(space)
            })
        }));
        drop(release);
        assert!(started.elapsed() < PROBE_LIMIT + Duration::from_secs(1));
        assert_eq!(spaces, BTreeMap::from([(3, space)]));
    }
}
