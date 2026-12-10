//! What a scan observes of a file: the attributes a restore applies, and the
//! stat signature that a later scan compares to tell whether the file has to be
//! read again.

use std::{
    fs::Metadata,
    os::unix::fs::MetadataExt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How close to the clock a file's mtime or ctime may be for its observation
/// to be trusted by the next scan. A file changed again within the same tick
/// of its filesystem's clock can keep its size and both times: 2 s covers FAT,
/// HFS+, UFS and the coarse Linux clock. Tests wait for a shorter one.
#[cfg(not(test))]
pub const RACY_MARGIN: Duration = Duration::from_secs(2);
#[cfg(test)]
pub const RACY_MARGIN: Duration = Duration::from_millis(100);

/// What a restore applies to a file besides its content.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Attributes {
    /// The permission bits of `st_mode` (with set-id and sticky), without the
    /// file type: the kind of an entry is kept apart.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Nanoseconds since the Unix epoch.
    pub mtime_ns: i64,
}

/// What a scan compares to tell a file that may have changed from one that has
/// not. `dev` is kept and not compared: it changes when a filesystem is
/// mounted again.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Signature {
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub dev: u64,
    pub nlink: u64,
}

impl Signature {
    /// Whether a file with this signature is the file seen with `cached`.
    #[must_use]
    pub fn matches(&self, cached: &Self) -> bool {
        self.size == cached.size
            && self.mtime_ns == cached.mtime_ns
            && self.ctime_ns == cached.ctime_ns
            && self.ino == cached.ino
    }
}

/// A file as a scan saw it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Observed {
    pub attributes: Attributes,
    pub signature: Signature,
}

impl Observed {
    /// What `metadata` (of a `stat`, an `lstat` or an `fstat`) says.
    #[must_use]
    pub fn of(metadata: &Metadata) -> Self {
        let mtime_ns = nanos(metadata.mtime(), metadata.mtime_nsec());
        Self {
            attributes: Attributes {
                mode: metadata.mode() & 0o7777,
                uid: metadata.uid(),
                gid: metadata.gid(),
                mtime_ns,
            },
            signature: Signature {
                size: metadata.size(),
                mtime_ns,
                ctime_ns: nanos(metadata.ctime(), metadata.ctime_nsec()),
                ino: metadata.ino(),
                dev: metadata.dev(),
                nlink: metadata.nlink(),
            },
        }
    }

    /// Whether the file may change again without its signature showing it:
    /// its mtime or its ctime is within [`RACY_MARGIN`] of `clock`, read just
    /// before the file was looked at (or later than it). The next scan reads
    /// such a file again.
    #[must_use]
    pub fn is_racy(&self, clock: SystemTime) -> bool {
        let clock = clock
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(RACY_MARGIN);
        let bound = i64::try_from(clock.as_nanos()).unwrap_or(i64::MAX);
        self.signature.mtime_ns >= bound || self.signature.ctime_ns >= bound
    }
}

/// Seconds and nanoseconds as nanoseconds since the epoch, saturated.
fn nanos(seconds: i64, nanoseconds: i64) -> i64 {
    seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(nanoseconds)
}

/// An unsigned 64-bit value as the catalog keeps it: the same bits in a signed
/// integer.
#[must_use]
pub const fn to_stored(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

/// The unsigned 64-bit value the catalog keeps as `stored`.
#[must_use]
pub const fn from_stored(stored: i64) -> u64 {
    u64::from_ne_bytes(stored.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn a_signature_is_what_a_stat_says() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("f");
        std::fs::write(&path, b"12345")?;
        let then = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&path)?
            .set_modified(then)?;
        let observed = Observed::of(&std::fs::symlink_metadata(&path)?);
        let metadata = std::fs::metadata(&path)?;

        assert_eq!(observed.signature.size, 5);
        assert_eq!(observed.signature.ino, metadata.ino());
        assert_eq!(observed.attributes.mode, metadata.mode() & 0o7777);
        assert_eq!(
            observed.attributes.mtime_ns,
            i64::try_from(then.duration_since(UNIX_EPOCH)?.as_nanos())?
        );
        assert_eq!(observed.signature.mtime_ns, observed.attributes.mtime_ns);
        // Its ctime is now: racy now, not once the margin has passed.
        assert!(observed.is_racy(SystemTime::now()));
        assert!(!observed.is_racy(SystemTime::now() + RACY_MARGIN + Duration::from_secs(1)));
        Ok(())
    }

    #[test]
    fn a_file_dated_in_the_future_is_racy() {
        let mut observed = Observed::default();
        observed.signature.mtime_ns = i64::MAX;
        assert!(observed.is_racy(SystemTime::now()));
        observed.signature.mtime_ns = 0;
        assert!(!observed.is_racy(SystemTime::now()));
    }

    #[test]
    fn an_unsigned_value_is_kept_with_its_bits() {
        for value in [0, 1, u64::MAX, 1 << 63, 12_345] {
            assert_eq!(from_stored(to_stored(value)), value);
        }
        assert_eq!(to_stored(u64::MAX), -1);
    }

    #[test]
    fn a_signature_matches_on_size_times_and_inode() {
        let cached = Signature {
            size: 1,
            mtime_ns: 2,
            ctime_ns: 3,
            ino: 4,
            dev: 5,
            nlink: 1,
        };
        assert!(cached.matches(&cached));
        // Another device or link count is the same file seen again.
        assert!(
            Signature {
                dev: 9,
                nlink: 2,
                ..cached
            }
            .matches(&cached)
        );
        for changed in [
            Signature { size: 9, ..cached },
            Signature {
                mtime_ns: 9,
                ..cached
            },
            Signature {
                ctime_ns: 9,
                ..cached
            },
            Signature { ino: 9, ..cached },
        ] {
            assert!(!changed.matches(&cached));
        }
    }
}
