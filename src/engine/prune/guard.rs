//! Review the exact retention selection before making changes.

use super::{NANOS_PER_SECOND, Retention, Selection};
use crate::db::sqlite::{PruneRecord, SqliteCatalog};
use anyhow::Result;
use jiff::Timestamp;

#[derive(Default)]
pub(crate) struct Window {
    pub total: u64,
    pub newest: Option<i64>,
    pub expired: u64,
    pub first_expired: Option<i64>,
    pub last_expired: Option<i64>,
}

impl Window {
    pub(crate) fn capture(
        catalog: &SqliteCatalog,
        policy: &Retention,
        now: Timestamp,
    ) -> Result<Self> {
        catalog.check_kept_versions(&policy.keep_versions)?;
        let mut selection = Selection::new(policy, now);
        let active = selection.active();
        let mut window = Self::default();
        catalog.prune_versions(|record| {
            if let PruneRecord::Version {
                id,
                completed_at,
                latest,
                pinned,
            } = record
            {
                window.total += 1;
                window.newest = window.newest.max(Some(completed_at));
                if active
                    && !selection.keep_version(id, completed_at, latest)?
                    && !latest
                    && !pinned
                {
                    window.expire(completed_at);
                }
            }
            Ok(())
        })?;
        Ok(window)
    }

    pub(crate) fn expire(&mut self, time: i64) {
        self.expired += 1;
        self.first_expired = Some(self.first_expired.map_or(time, |first| first.min(time)));
        self.last_expired = self.last_expired.max(Some(time));
    }

    pub(crate) fn warning(
        &self,
        policy: &Retention,
        now: Timestamp,
        allow: Option<u64>,
    ) -> Option<(String, bool)> {
        let selection = Selection::new(policy, now);
        let mut reasons = Vec::new();
        if self.expired >= 5 && self.expired > self.total / 2 {
            reasons.push("more than half of the completed versions would be removed".to_owned());
        }
        if let Some(newest) = self.newest {
            let nanos = i128::from(newest) * NANOS_PER_SECOND;
            if nanos > now.as_nanosecond() {
                reasons.push(format!(
                    "the clock is before the newest completion ({})",
                    date(newest)
                ));
            }
            if selection.last == 0
                && selection.buckets.iter().all(|b| b.remaining == 0)
                && selection.cutoff.is_some_and(|cutoff| nanos < cutoff)
            {
                reasons.push(format!(
                    "the newest completion ({}) is outside --keep-within",
                    date(newest)
                ));
            }
        }
        let confirmed = allow == Some(self.expired);
        if allow.is_some() && !confirmed {
            reasons.push("the supplied approval count does not match the removal count".into());
        }
        if reasons.is_empty() {
            return None;
        }
        let dates = self.first_expired.zip(self.last_expired).map_or_else(
            || "No completion dates to remove.".to_owned(),
            |(first, last)| {
                format!(
                    "Oldest removal {}. Newest removal {}.",
                    date(first),
                    date(last)
                )
            },
        );
        let approval = if confirmed {
            "Approved with --allow-large."
        } else {
            "To approve the selection, pass its removal count to --allow-large."
        };
        Some((
            format!(
                "Retention warning. Would remove {} of {} completed versions. {dates} Clock {now}. {}. Check the clock and inspect the selection with --dry-run. {approval}",
                self.expired,
                self.total,
                reasons.join(", ")
            ),
            confirmed,
        ))
    }
}

pub(crate) fn date(time: i64) -> String {
    Timestamp::from_second(time).map_or_else(|_| format!("{time} Unix seconds"), |t| t.to_string())
}
