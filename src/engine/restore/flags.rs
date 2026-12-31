//! Final flag writes and notices for flags that could not be given.

use crate::utils::{
    file_flags::{self, Observation, System},
    format::escaped_path,
};
use rustix::fd::BorrowedFd;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Mutex, PoisonError},
};

pub(super) struct Flags {
    pub(super) system: System,
    notices: Mutex<Notices>,
}

#[derive(Default)]
struct Notices {
    flags: BTreeMap<u64, FlagNotice>,
    general: BTreeMap<&'static str, Paths>,
}

#[derive(Default)]
struct FlagNotice {
    needs_root: bool,
    reasons: BTreeMap<&'static str, Paths>,
}

#[derive(Default)]
struct Paths {
    count: usize,
    samples: Vec<String>,
}

impl Paths {
    fn add(&mut self, path: &Path) {
        self.count += 1;
        if self.samples.len() < 4 {
            self.samples.push(escaped_path(path));
        }
    }

    fn describe(&self, reason: &str) -> String {
        let entries = if self.count == 1 { "entry" } else { "entries" };
        format!(
            "{reason} on {} {entries} ({})",
            self.count,
            self.samples.join(", ")
        )
    }
}

pub(super) fn blocks_children(fd: BorrowedFd<'_>) -> bool {
    file_flags::read(fd).is_ok_and(|bits| bits & System::NATIVE.table().blocks_children != 0)
}

pub(super) fn blocks_replacement(fd: BorrowedFd<'_>) -> bool {
    file_flags::read(fd).is_ok_and(blocks_entry)
}

fn blocks_entry(bits: u64) -> bool {
    bits & System::NATIVE.table().blocks_replacement != 0
}

impl Flags {
    pub(super) fn new(system: System) -> Self {
        Self {
            system,
            notices: Mutex::default(),
        }
    }

    fn has_native_observation(&self, wanted: Observation) -> bool {
        self.system == System::NATIVE && wanted.bits().is_some()
    }

    fn read(&self, wanted: Observation, fd: BorrowedFd<'_>) -> Option<u64> {
        self.has_native_observation(wanted)
            .then(|| file_flags::read(fd).ok())
            .flatten()
    }

    fn writable(&self) -> u64 {
        let table = self.system.table();
        if rustix::process::geteuid().is_root() {
            table.given
        } else {
            table.given & !table.root
        }
    }

    pub(super) fn wants_blocking(&self, wanted: Observation) -> bool {
        self.system == System::NATIVE
            && wanted
                .bits()
                .is_some_and(|bits| blocks_entry(bits & self.writable()))
    }

    /// Report flags for which there is no usable descriptor.
    pub(super) fn withheld(&self, path: &Path, wanted: Observation) {
        self.note(path, "could not be given", self.requested(path, wanted, 0));
    }

    pub(super) fn kept(&self, path: &Path, wanted: Observation, fd: BorrowedFd<'_>) {
        self.kept_bits(path, wanted, self.read(wanted, fd));
    }

    pub(super) fn kept_bits(&self, path: &Path, wanted: Observation, found: Option<u64>) {
        let bits = self.requested(path, wanted, found.unwrap_or(0));
        if let Some(found) = found.filter(|_| self.has_native_observation(wanted)) {
            let differ = (found ^ bits) & self.writable();
            self.note(path, MISSING, differ & bits);
            self.note(path, EXTRA, differ & found);
        } else {
            self.note(path, "could not be checked", bits);
        }
    }

    /// Consume the source's raw mask. Interpret bits only on their own
    /// system. Report flags that cannot be attempted, even when no bits
    /// remain to be written.
    fn requested(&self, path: &Path, wanted: Observation, found: u64) -> u64 {
        let Some(bits) = wanted.bits() else {
            if wanted == Observation::Unreadable {
                self.add(path, "source file flags could not be read");
            }
            return 0;
        };
        let table = self.system.table();
        self.note(
            path,
            "is unknown",
            bits & !(table.given | table.reported | table.ignored),
        );
        self.note(path, "was saved for reference", bits & table.reported);
        if self.system != System::NATIVE {
            self.note(path, "belongs to a different system", bits & table.given);
            return 0;
        }
        let writable = self.writable();
        let root_missing = bits & table.root & !writable & !found;
        if root_missing != 0 {
            let mut notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
            for bit in each_bit(root_missing) {
                notices.flags.entry(bit).or_default().needs_root = true;
            }
        }
        bits & writable
    }

    pub(super) fn give_file(
        &self,
        path: &Path,
        fd: BorrowedFd<'_>,
        wanted: Observation,
        links: Option<u64>,
    ) {
        if wanted == Observation::Omitted {
            return;
        }
        let settled = links.is_some_and(|links| {
            rustix::fs::fstat(fd).is_ok_and(|stat| i128::from(stat.st_nlink) == i128::from(links))
        });
        self.give(path, fd, wanted, settled);
    }

    /// Only call for a newly made inode or a directory taken for settlement.
    /// For files, the link count also proves no temporary
    /// hard-link name remains. A failed flag write is a metadata notice.
    pub(super) fn give(
        &self,
        path: &Path,
        fd: BorrowedFd<'_>,
        wanted: Observation,
        settled: bool,
    ) -> bool {
        let found = self.read(wanted, fd);
        self.give_with(
            path,
            wanted,
            settled,
            found,
            || file_flags::read(fd),
            |bits| file_flags::write(fd, bits),
            Some(fd),
        )
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn give_link(
        &self,
        path: &Path,
        fd: BorrowedFd<'_>,
        wanted: Observation,
        settled: bool,
    ) {
        let found = self.read(wanted, fd);
        self.give_with(
            path,
            wanted,
            settled,
            found,
            || file_flags::read(fd),
            |bits| write_link(fd, bits),
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn give_with(
        &self,
        path: &Path,
        wanted: Observation,
        settled: bool,
        found: Option<u64>,
        read: impl Fn() -> rustix::io::Result<u64>,
        write: impl Fn(u64) -> rustix::io::Result<()>,
        sync: Option<BorrowedFd<'_>>,
    ) -> bool {
        let bits = self.requested(path, wanted, found.unwrap_or(0));
        let table = self.system.table();
        let Some(mut now) = found else {
            self.note(path, "could not be given", bits);
            return false;
        };
        let mut delta = (bits ^ now) & self.writable();
        let blocking = table.blocks_replacement;
        // An immutable, append-only or no-unlink inode is never cleared
        // or otherwise altered in place, even by an overwrite.
        if now & blocking != 0 {
            self.note(path, "could not be given", delta);
            return false;
        }
        if !settled {
            self.note(
                path,
                "was not given, as the entry was not finished,",
                delta & blocking,
            );
            delta &= !blocking;
        }
        let before = now;
        let mut refused = 0;
        let mut verified = true;
        // Try ordinary user and system changes independently. Add all
        // blocking bits together as the final write.
        let root = table.root;
        for part in [
            delta & !(root | blocking),
            delta & root & !blocking,
            delta & blocking,
        ] {
            if part == 0 {
                continue;
            }
            if write((now & !part) | (bits & part)).is_err() {
                refused |= part;
            }
            let read_back = read();
            let Ok(found) = read_back else {
                self.note(path, "could not be verified", delta & (now ^ bits));
                verified = false;
                break;
            };
            now = found;
        }
        if verified {
            refused |= (now ^ bits) & delta;
        }
        self.note(path, "could not be given", refused);
        if (before != now || !verified)
            && let Some(fd) = sync
            && let Err(err) = crate::utils::durability::sync(fd)
            && !crate::utils::durability::unsupported(err)
        {
            self.add(path, "file flags could not be synced");
        }
        before != now
    }

    fn note(&self, path: &Path, reason: &'static str, bits: u64) {
        if bits == 0 {
            return;
        }
        let mut notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        for bit in each_bit(bits) {
            notices
                .flags
                .entry(bit)
                .or_default()
                .reasons
                .entry(reason)
                .or_default()
                .add(path);
        }
    }

    fn add(&self, path: &Path, message: &'static str) {
        let mut notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        notices.general.entry(message).or_default().add(path);
    }

    pub(super) fn warnings(&self) -> Vec<String> {
        let notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        notices
            .flags
            .iter()
            .map(|(&bit, note)| {
                let name = self
                    .system
                    .table()
                    .name(bit)
                    .map_or_else(|| format!("{bit:#x}"), str::to_owned);
                let reasons = note
                    .needs_root
                    .then(|| "needs root".to_owned())
                    .into_iter()
                    .chain(
                        note.reasons
                            .iter()
                            .map(|(reason, paths)| paths.describe(reason)),
                    )
                    .collect::<Vec<_>>();
                format!("the {name} file flag {}", reasons.join(" and "))
            })
            .chain(
                notices
                    .general
                    .iter()
                    .map(|(reason, paths)| paths.describe(reason)),
            )
            .collect()
    }
}

#[cfg(target_os = "macos")]
fn write_link(fd: BorrowedFd<'_>, bits: u64) -> rustix::io::Result<()> {
    file_flags::write(fd, bits)
}

#[cfg(target_os = "freebsd")]
fn write_link(fd: BorrowedFd<'_>, bits: u64) -> rustix::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: an empty pathname uses only the held O_PATH descriptor.
    let result =
        unsafe { libc::chflagsat(fd.as_raw_fd(), c"".as_ptr(), bits, libc::AT_EMPTY_PATH) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .map_or(rustix::io::Errno::IO, rustix::io::Errno::from_raw_os_error))
    }
}

fn each_bit(mut bits: u64) -> impl Iterator<Item = u64> {
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let bit = 1 << bits.trailing_zeros();
        bits &= !bit;
        Some(bit)
    })
}

/// What differs at an entry that is left as it is.
const MISSING: &str = "is on record and missing";
const EXTRA: &str = "is set and not on record";

/// Existing blocking flags are never cleared to make replacement work.
pub(super) const BLOCKED: &str = "its file flags block replacement";

pub(super) fn blocks_name(
    directory: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    stat: &rustix::fs::Stat,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{AtFlags, StatxAttributes, StatxFlags, statx};
        let _ = stat;
        statx(
            directory,
            name,
            AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::empty(),
        )
        .is_ok_and(|stat| {
            (stat.stx_attributes & stat.stx_attributes_mask)
                .intersects(StatxAttributes::IMMUTABLE | StatxAttributes::APPEND)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (directory, name);
        file_flags::from_stat(stat).bits().is_some_and(blocks_entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_flags_report_only_relevant_differences() {
        let native = System::NATIVE;
        let table = native.table();
        let flags = Flags::new(native);
        let path = Path::new("/entry");
        flags.kept_bits(path, Observation::Known(table.ignored), Some(0));
        flags.kept_bits(path, Observation::Known(0), Some(table.ignored));
        flags.kept_bits(path, Observation::Unsupported, Some(table.given));
        assert_eq!(flags.warnings(), Vec::<String>::new());
        flags.kept_bits(path, Observation::Known(0), Some(table.given));
        let warnings = flags.warnings();
        assert_eq!(warnings.len(), flags.writable().count_ones() as usize);
        assert!(warnings.iter().all(|note| note.contains(EXTRA)));
    }

    #[test]
    fn unknown_and_foreign_flags_are_reported_without_becoming_native_bits() {
        let foreign = if System::NATIVE == System::Linux {
            System::Freebsd
        } else {
            System::Linux
        };
        let flags = Flags::new(foreign);
        let wanted = Observation::Known(foreign.table().given | (1 << 63));
        flags.kept_bits(Path::new("/entry"), wanted, Some(0));
        let warnings = flags.warnings();
        assert!(
            warnings
                .iter()
                .any(|note| note.contains("0x8000000000000000 file flag is unknown"))
        );
        assert!(
            warnings
                .iter()
                .any(|note| note.contains("file flag belongs to a different system"))
        );
    }

    #[test]
    fn privileged_flags_are_reported_once_per_kind_for_an_unprivileged_user() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let flags = Flags::new(System::NATIVE);
        let table = System::NATIVE.table();
        let request = Observation::Known(table.given);
        for path in ["/one", "/two"] {
            assert_eq!(
                flags.requested(Path::new(path), request, 0),
                table.given & !table.root
            );
        }
        let warnings = flags.warnings();
        assert_eq!(warnings.len(), table.root.count_ones() as usize);
        assert!(warnings.iter().all(|note| note.ends_with("needs root")));
    }

    #[test]
    fn each_flag_has_one_notice_even_with_several_reasons() {
        let flags = Flags::new(System::NATIVE);
        let bit = if System::NATIVE == System::Linux {
            0x40
        } else {
            1
        };
        let wanted = Observation::Known(bit);
        flags.withheld(Path::new("/link"), wanted);
        flags.kept_bits(Path::new("/file"), wanted, Some(0));
        assert_eq!(
            flags.warnings(),
            [
                "the nodump file flag could not be given on 1 entry (/link) and is on record and missing on 1 entry (/file)"
            ]
        );
    }
}
