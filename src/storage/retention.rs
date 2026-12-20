//! The Object Lock retention an S3 destination is configured with: a mode and
//! a whole number of days, sent with every create at that destination.
//! Unset, a destination inherits the default of its bucket, if any.

use super::s3::protection::RetentionMode;
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

/// The longest explicit retention. A bucket can impose a narrower range.
pub const MAX_DAYS: u32 = 365;

const DAY: u64 = 86_400;

/// A retention of whole days (1 to [`MAX_DAYS`]) in one mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retention {
    mode: RetentionMode,
    days: u16,
}

impl Retention {
    /// # Errors
    /// Returns an error unless `days` is 1 to [`MAX_DAYS`].
    pub fn new(mode: RetentionMode, days: u32) -> Result<Self> {
        ensure!(
            (1..=MAX_DAYS).contains(&days),
            "A retention is a whole number of days from 1 to {MAX_DAYS}"
        );
        Ok(Self {
            mode,
            days: u16::try_from(days)?,
        })
    }

    #[must_use]
    pub const fn mode(self) -> RetentionMode {
        self.mode
    }

    #[must_use]
    pub const fn days(self) -> u32 {
        self.days as u32
    }

    /// The mode as the catalog records it and S3 spells it.
    #[must_use]
    pub const fn mode_tag(self) -> &'static str {
        match self.mode {
            RetentionMode::Compliance => "COMPLIANCE",
            RetentionMode::Governance => "GOVERNANCE",
        }
    }

    /// The retention a catalog row records.
    ///
    /// # Errors
    /// Returns an error for a mode or a number of days that is not valid.
    pub fn from_record(mode: &str, days: i64) -> Result<Self> {
        let mode = match mode {
            "COMPLIANCE" => RetentionMode::Compliance,
            "GOVERNANCE" => RetentionMode::Governance,
            _ => bail!("The retention mode in the catalog is damaged"),
        };
        Self::new(
            mode,
            u32::try_from(days).context("The retention days in the catalog are damaged")?,
        )
    }

    /// The date until which an object created at `now` is kept, as a UTC
    /// RFC 3339 timestamp of whole seconds: `now` rounded up to the next
    /// second, plus the days.
    ///
    /// # Errors
    /// Returns an error when the clock is before 1970 or the date cannot be
    /// told.
    pub fn retain_until(self, now: SystemTime) -> Result<String> {
        let since = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow!("The clock is before 1970: no retention date can be set"))?;
        let rounded = since.as_secs() + u64::from(since.subsec_nanos() > 0);
        let until = rounded
            .checked_add(u64::from(self.days) * DAY)
            .and_then(|seconds| i64::try_from(seconds).ok())
            .ok_or_else(|| anyhow!("The retention date is out of range"))?;
        let stamp = jiff::Timestamp::from_second(until)
            .map_err(|_| anyhow!("The retention date is out of range"))?;
        Ok(stamp.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
    }
}

impl fmt::Display for Retention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.days;
        let mode = match self.mode {
            RetentionMode::Compliance => "compliance",
            RetentionMode::Governance => "governance",
        };
        write!(f, "{mode}, {days} day{}", if days == 1 { "" } else { "s" })
    }
}

/// The clock of the writes, which a test can replace.
pub type Clock = std::sync::Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// A moment `seconds` after the epoch, for tests of a clock.
#[cfg(test)]
pub(crate) fn at(seconds: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::new(seconds, nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn days_are_one_to_a_year() -> Result<()> {
        assert!(Retention::new(RetentionMode::Compliance, 0).is_err());
        assert!(Retention::new(RetentionMode::Compliance, 366).is_err());
        assert_eq!(Retention::new(RetentionMode::Compliance, 1)?.days(), 1);
        assert_eq!(Retention::new(RetentionMode::Governance, 365)?.days(), 365);
        Ok(())
    }

    #[test]
    fn the_date_rounds_the_seconds_up() -> Result<()> {
        let one = Retention::new(RetentionMode::Compliance, 1)?;
        // 2027-01-01T00:00:00Z
        let new_year = 1_798_761_600;
        assert_eq!(one.retain_until(at(new_year, 0))?, "2027-01-02T00:00:00Z");
        assert_eq!(one.retain_until(at(new_year, 1))?, "2027-01-02T00:00:01Z");
        assert_eq!(
            one.retain_until(at(new_year - 1, 999_999_999))?,
            "2027-01-02T00:00:00Z"
        );
        let year = Retention::new(RetentionMode::Governance, 365)?;
        assert_eq!(year.retain_until(at(new_year, 0))?, "2028-01-01T00:00:00Z");
        Ok(())
    }

    #[test]
    fn a_clock_before_1970_is_refused() -> Result<()> {
        let one = Retention::new(RetentionMode::Compliance, 1)?;
        assert!(
            one.retain_until(UNIX_EPOCH - Duration::from_secs(1))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn a_record_is_read_back() -> Result<()> {
        let kept = Retention::new(RetentionMode::Governance, 30)?;
        assert_eq!(Retention::from_record(kept.mode_tag(), 30)?, kept);
        assert!(Retention::from_record("COMPLIANCE", 0).is_err());
        assert!(Retention::from_record("FOREVER", 5).is_err());
        Ok(())
    }
}
