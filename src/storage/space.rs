//! Filesystem capacity available to an unprivileged writer, where reported.

use rustix::fd::BorrowedFd;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DiskSpace {
    pub device: i128,
    pub total: u64,
    pub used: u64,
    pub available: u64,
}

impl DiskSpace {
    fn from_blocks(
        device: i128,
        block: u64,
        total: u64,
        free: u64,
        available: u64,
    ) -> Option<Self> {
        if block == 0 || total == 0 || available > free || free > total {
            return None;
        }
        Some(Self {
            device,
            total: total.checked_mul(block)?,
            used: (total - free).checked_mul(block)?,
            available: available.checked_mul(block)?,
        })
    }
}

/// Use the open namespace so an unmounted disk cannot be mistaken for its
/// mount point. The result describes the filesystem, with no separate quota
/// guarantee. rustix handles the native statvfs layouts on all three systems.
pub(crate) fn sample(fd: BorrowedFd<'_>) -> Option<DiskSpace> {
    let stat = rustix::fs::fstatvfs(fd).ok()?;
    let device = i128::from(rustix::fs::fstat(fd).ok()?.st_dev);
    DiskSpace::from_blocks(
        device,
        stat.f_frsize,
        stat.f_blocks,
        stat.f_bfree,
        stat.f_bavail,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::os::fd::AsFd;

    #[test]
    fn uses_available_blocks_and_handles_unknown_numbers() {
        assert_eq!(
            DiskSpace::from_blocks(9, 512, 100, 20, 15),
            Some(DiskSpace {
                device: 9,
                total: 51_200,
                used: 40_960,
                available: 7_680
            })
        );
        assert!(DiskSpace::from_blocks(9, 1, 0, 0, 0).is_none());
        assert!(DiskSpace::from_blocks(9, 1, 100, 20, u64::MAX).is_none());
        assert!(DiskSpace::from_blocks(9, 512, u64::MAX, 0, 0).is_none());
    }

    #[test]
    fn reads_the_filesystem_of_an_open_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fd = std::fs::File::open(dir.path())?;
        let space = sample(fd.as_fd()).ok_or_else(|| anyhow::anyhow!("missing statvfs numbers"))?;
        assert!(space.total > 0 && space.used + space.available <= space.total);
        Ok(())
    }
}
