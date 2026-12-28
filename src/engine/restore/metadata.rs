//! Restore policy for the catalog's extended metadata, independent of names.

use super::output::{mode_for, permissions_of, set_mode};
use crate::{
    db::sqlite::{RestoreAttributes, RestoreEntry, SqliteCatalog},
    utils::{
        attributes::{
            self,
            restore::{self, ACCESS, DEFAULT, Set},
        },
        format::escaped_path,
        stat::Attributes,
    },
};
use anyhow::Result;
use std::{
    fs::File,
    os::fd::{AsFd, BorrowedFd},
    path::Path,
    sync::{Mutex, PoisonError},
};

#[cfg(all(test, target_os = "linux"))]
mod tests;

pub(super) type InodeMetadata = (Attributes, Option<i64>, AccessOutcome);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AccessOutcome {
    Mode,
    Recorded,
    Private,
}

/// Set IDs identify canonical bytes. Evidence flags are not delivered metadata.
pub(super) fn link_metadata(entry: &RestoreEntry) -> InodeMetadata {
    let record = entry.extended;
    let mut wanted = entry.attributes;
    let access = match i64::from(record.access) {
        0 | attributes::ABSENT => AccessOutcome::Mode,
        attributes::RECORDED if !record.carried && restore::POSIX => AccessOutcome::Recorded,
        _ => AccessOutcome::Private,
    };
    if access == AccessOutcome::Private {
        wanted.mode = private_mode(&wanted);
    }
    let set = (record.system == attributes::SYSTEM)
        .then_some(record.id)
        .flatten();
    (wanted, set, access)
}

#[derive(Clone, Copy, Default)]
pub(super) struct Problems(u16);

const PLAIN: u16 = 1;
const ACCESS_LOST: u16 = 2;
const DEFAULT_LOST: u16 = 4;
const INVALID: u16 = 8;
const OMITTED: u16 = 16;
const DIFFERENT_PLAIN: u16 = 32;
const DIFFERENT_ACL: u16 = 64;
pub(super) const SPLIT: Problems = Problems(128);
const INCOMPLETE: u16 = 256;
const CORRECTED_PLAIN: u16 = 512;
const CORRECTED_ACL: u16 = 1024;
const UNREAD: u16 = 2048;
const PRIVATE: u16 = 4096;

const KINDS: [(u16, &str); 13] = [
    (PLAIN, "plain attributes could not be given"),
    (ACCESS_LOST, "access ACL could not be given"),
    (
        PRIVATE,
        "access ACL could not be given: private to its owner",
    ),
    (DEFAULT_LOST, "default ACL could not be given"),
    (INVALID, "attribute set was invalid"),
    (
        OMITTED,
        "attributes of a different system or excluded kind were not given",
    ),
    (DIFFERENT_PLAIN, "existing plain attributes left alone"),
    (DIFFERENT_ACL, "existing ACL left alone"),
    (
        SPLIT.0,
        "hard-link names with different metadata were kept apart",
    ),
    (INCOMPLETE, "the source recorded incomplete attributes"),
    (CORRECTED_PLAIN, "existing plain attributes corrected"),
    (CORRECTED_ACL, "existing ACL corrected"),
    (UNREAD, "attribute set could not be read"),
];

impl Problems {
    pub(super) fn differs(self) -> bool {
        self.0 & (DIFFERENT_PLAIN | DIFFERENT_ACL) != 0
    }

    pub(super) fn left_alone(self) -> Self {
        Self(self.0 & (DIFFERENT_PLAIN | DIFFERENT_ACL | INVALID | UNREAD | OMITTED | INCOMPLETE))
    }

    pub(super) fn corrected(self, compared: Self) -> Self {
        let mut result = self.0;
        if compared.0 & DIFFERENT_PLAIN != 0 && result & PLAIN == 0 {
            result |= CORRECTED_PLAIN;
        }
        if compared.0 & DIFFERENT_ACL != 0 && result & (ACCESS_LOST | DEFAULT_LOST | PRIVATE) == 0 {
            result |= CORRECTED_ACL;
        }
        Self(result)
    }

    pub(super) fn has_corrections(self) -> bool {
        self.0 & (CORRECTED_PLAIN | CORRECTED_ACL) != 0
    }

    pub(super) fn access_fallback(self) -> bool {
        self.0 & PRIVATE != 0
    }

    pub(super) fn only_plain_differs(self) -> bool {
        self.0 & (DIFFERENT_PLAIN | DIFFERENT_ACL) == DIFFERENT_PLAIN
    }

    pub(super) fn plain_refused(self) -> Self {
        Self(self.0 & !DIFFERENT_PLAIN | PLAIN)
    }

    pub(super) fn set_unavailable(self) -> bool {
        self.0 & (INVALID | UNREAD) != 0
    }
}

#[derive(Default)]
pub(super) struct Notices(Mutex<[(usize, Vec<String>); KINDS.len()]>);

impl Notices {
    pub fn note(&self, path: &Path, problems: Problems) {
        if problems.0 == 0 {
            return;
        }
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for ((bit, _), (count, samples)) in KINDS.into_iter().zip(entries.iter_mut()) {
            if problems.0 & bit != 0 {
                *count += 1;
                if samples.len() < 4 {
                    let sample = escaped_path(path);
                    if !samples.contains(&sample) {
                        samples.push(sample);
                    }
                }
            }
        }
    }

    pub fn warnings(&self) -> Vec<String> {
        let entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        KINDS
            .into_iter()
            .zip(entries.iter())
            .filter(|(_, (count, _))| *count > 0)
            .map(|((_, kind), (count, samples))| {
                format!("Restore metadata: {kind} ({count}); {}", samples.join(", "))
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct Metadata {
    record: RestoreAttributes,
    set: Set,
    invalid: bool,
    unread: bool,
}

impl Metadata {
    pub fn load(
        record: RestoreAttributes,
        catalog: &SqliteCatalog,
        hash: Option<crate::utils::hash::ContentId>,
        mode: u32,
    ) -> Self {
        let access = i64::from(record.access) == attributes::RECORDED;
        let default = i64::from(record.default) == attributes::RECORDED;
        if record == RestoreAttributes::default() {
            return Self::default();
        }
        let mut unread = false;
        let set = match (record.id, hash) {
            (Some(id), Some(hash)) => {
                let bytes = catalog.restore_attribute_set(id, hash).or_else(|err| {
                    if invalid_set_read(&err) {
                        Err(err)
                    } else {
                        catalog.restore_attribute_set(id, hash)
                    }
                });
                unread = bytes.as_ref().is_err_and(|err| !invalid_set_read(err));
                bytes.ok().and_then(|bytes| {
                    Set::checked(bytes, record.system, mode, access, default).ok()
                })
            }
            (None, _) if !access && !default => Some(Set::default()),
            _ => None,
        };
        Self {
            record,
            invalid: set.is_none(),
            unread,
            set: set.unwrap_or_default(),
        }
    }

    fn problems(&self) -> Problems {
        let mut bits = 0;
        if self.invalid {
            bits |= if self.unread { UNREAD } else { INVALID };
        }
        if self.set.omitted() {
            bits |= OMITTED;
        }
        if self.record.missing != 0 {
            bits |= INCOMPLETE;
        }
        Problems(bits)
    }

    fn check_plain(&self) -> bool {
        !self.invalid && self.record.state != 0 && self.record.system == attributes::SYSTEM
    }

    fn complete(&self) -> bool {
        self.check_plain() && i64::from(self.record.state) == attributes::COMPLETE
    }

    fn lost(&self, state: u8) -> bool {
        !matches!(i64::from(state), 0 | attributes::ABSENT)
            && (i64::from(state) != attributes::RECORDED
                || self.record.carried
                || self.invalid
                || !restore::POSIX)
    }

    fn access(&self, wanted: &Attributes, stat: &rustix::fs::Stat) -> Access<'_> {
        let state = i64::from(self.record.access);
        if self.invalid || self.lost(self.record.access) {
            Access::Private
        } else if state != attributes::RECORDED {
            Access::Mode
        } else if (stat.st_uid, stat.st_gid) == (wanted.uid, wanted.gid)
            && let Some(value) = self.set.acl(ACCESS)
        {
            Access::Recorded(value)
        } else {
            Access::Private
        }
    }

    fn default_acl(&self) -> Option<&[u8]> {
        (i64::from(self.record.default) == attributes::RECORDED && !self.lost(self.record.default))
            .then(|| self.set.acl(DEFAULT))
            .flatten()
    }

    pub fn legacy(&self) -> bool {
        self.record.state == 0
    }

    /// Unknown and unsupported kinds do not establish a grant.
    pub fn wider_access_acl(
        &self,
        fd: BorrowedFd<'_>,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
    ) -> bool {
        if self.legacy()
            || !restore::POSIX
            || self.record.system != attributes::SYSTEM
            || self.invalid
            || self.lost(self.record.access)
        {
            return false;
        }
        let recorded = self.set.acl(ACCESS);
        restore::acl_grants_more(
            fd,
            (stat.st_uid, stat.st_gid),
            recorded,
            wanted.mode,
            (wanted.uid, wanted.gid),
        )
    }

    pub fn compare(
        &self,
        file: &File,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
        directory: bool,
    ) -> (Option<u32>, Problems) {
        let fd = file.as_fd();
        let mut problems = self.problems();
        if self.legacy() {
            return (None, problems);
        }
        if self.check_plain() {
            let (matches, refused) = self.set.plain_matches(fd, self.complete(), None);
            if !matches {
                problems.0 |= DIFFERENT_PLAIN;
            }
            if refused {
                problems.0 |= PLAIN;
            }
        }
        let mode = match self.access(wanted, stat) {
            Access::Mode => {
                if !restore::acl_absent(fd, ACCESS) {
                    problems.0 |= DIFFERENT_ACL;
                }
                None
            }
            Access::Recorded(value) if !restore::acl_unsupported(fd) => {
                if !(if directory {
                    restore::same_access(fd, value)
                } else {
                    restore::acl_matches(fd, ACCESS, Some(value))
                }) {
                    problems.0 |= DIFFERENT_ACL;
                }
                None
            }
            Access::Private | Access::Recorded(_) => {
                problems.0 |= if directory { ACCESS_LOST } else { PRIVATE };
                if !restore::acl_absent(fd, ACCESS) {
                    problems.0 |= DIFFERENT_ACL;
                }
                Some(private_mode(wanted))
            }
        };
        if directory {
            if self.lost(self.record.default) {
                problems.0 |= DEFAULT_LOST;
            }
            if !restore::acl_matches(fd, DEFAULT, self.default_acl()) {
                problems.0 |= DIFFERENT_ACL;
            }
        }
        (mode, problems)
    }

    pub fn probe_plain(&self, file: BorrowedFd<'_>, stage: BorrowedFd<'_>) -> bool {
        if let Some(value) = self.set.acl(ACCESS)
            && !self.lost(self.record.access)
            && !restore::acl_absent(file, ACCESS)
            && !(restore::write_acl(stage, ACCESS, value) && restore::open_acl_to_owner(stage))
        {
            return false;
        }
        let (matches, refused) = self.set.plain_matches(file, self.complete(), Some(stage));
        matches && refused
    }

    fn give_acl(
        &self,
        fd: BorrowedFd<'_>,
        name: &[u8],
        value: &[u8],
        problems: &mut Problems,
    ) -> bool {
        let (given, plain) = self.set.write_priority_acl(fd, name, value);
        if !plain {
            problems.0 |= PLAIN;
        }
        given
    }

    pub fn write_plain(&self, fd: BorrowedFd<'_>, existing: bool) -> Problems {
        let mut problems = self.problems();
        if self.check_plain() && !self.set.write_plain(fd, existing && self.complete()) {
            problems.0 |= PLAIN;
        }
        problems
    }

    pub fn write_default(&self, fd: BorrowedFd<'_>, problems: &mut Problems) {
        if self.legacy() {
            return;
        }
        let given = match self.default_acl() {
            Some(value) => {
                if restore::acl_matches(fd, DEFAULT, Some(value))
                    || (self.give_acl(fd, DEFAULT, value, problems)
                        && restore::acl_matches(fd, DEFAULT, Some(value)))
                {
                    true
                } else {
                    restore::clear_acl(fd, DEFAULT);
                    false
                }
            }
            None => restore::clear_acl(fd, DEFAULT) && !self.lost(self.record.default),
        };
        if !given {
            problems.0 |= DEFAULT_LOST;
        }
    }

    pub fn fill_directory(
        &self,
        file: &File,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
        found: u32,
    ) -> Result<(u32, Problems, bool)> {
        let fd = file.as_fd();
        let mut problems = self.problems();
        let mut added = false;
        if self.check_plain() {
            let (new, different, refused) = self.set.fill_plain(fd);
            added = new;
            if different {
                problems.0 |= DIFFERENT_PLAIN;
            }
            if refused {
                problems.0 |= PLAIN;
            }
        }
        let default = Self::fill_acl(
            fd,
            DEFAULT,
            self.default_acl(),
            self.lost(self.record.default),
        );
        default.note(&mut problems, DEFAULT_LOST);
        added |= default == Fill::Added;
        let mode = mode_for(wanted, stat.st_uid, stat.st_gid);
        let absent = restore::acl_absent(fd, ACCESS);
        let access = self.access(wanted, stat);
        let unknown =
            matches!(access, Access::Private) || !absent && !restore::acl_present(fd, ACCESS);
        let mut limited = mode & (found | 0o7700);
        if unknown {
            limited &= !0o6000;
        }
        let (target, outcome) = match access {
            Access::Mode if absent => (mode, Fill::Same),
            Access::Recorded(value) if restore::same_access(fd, value) => (mode, Fill::Same),
            Access::Recorded(value) if absent => {
                if give_missing_access(file, mode, limited, value, (wanted.uid, wanted.gid))? {
                    (mode, Fill::Added)
                } else {
                    (limited & !0o6000, Fill::Refused)
                }
            }
            Access::Private if absent => (limited, Fill::Refused),
            Access::Mode | Access::Recorded(_) | Access::Private => (limited, Fill::Local),
        };
        outcome.note(&mut problems, ACCESS_LOST);
        if outcome != Fill::Added && permissions_of(&rustix::fs::fstat(file)?) != target {
            set_mode(file, target)?;
        }
        Ok((target, problems, added || outcome == Fill::Added))
    }

    fn fill_acl(fd: BorrowedFd<'_>, name: &[u8], expected: Option<&[u8]>, unknown: bool) -> Fill {
        if unknown {
            return if restore::acl_absent(fd, name) {
                Fill::Refused
            } else {
                Fill::Local
            };
        }
        if restore::acl_matches(fd, name, expected) {
            return Fill::Same;
        }
        if !restore::acl_absent(fd, name) {
            return Fill::Local;
        }
        if let Some(value) = expected
            && restore::write_acl(fd, name, value)
        {
            if restore::acl_matches(fd, name, Some(value)) {
                return Fill::Added;
            }
            restore::clear_acl(fd, name);
        }
        Fill::Refused
    }

    pub fn set_access(
        &self,
        file: &File,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
        problems: &mut Problems,
    ) -> Result<u32> {
        let fd = file.as_fd();
        let mode = mode_for(wanted, stat.st_uid, stat.st_gid);
        let access = self.access(wanted, stat);
        let absent = restore::acl_absent(fd, ACCESS);
        if !absent && stat.st_mode & 0o077 != 0 {
            // Do not unmask an existing ACL's owning-group entry when removing it.
            set_mode(file, permissions_of(stat) & 0o700)?;
        }
        if absent || restore::clear_acl(fd, ACCESS) {
            match access {
                Access::Mode => {
                    set_mode(file, mode)?;
                    return Ok(mode);
                }
                Access::Recorded(value) => {
                    if self.give_acl(fd, ACCESS, value, problems)
                        && set_mode(file, mode).is_ok()
                        && restore::acl_matches(fd, ACCESS, Some(value))
                    {
                        let now = rustix::fs::fstat(file)?;
                        if permissions_of(&now) == mode
                            && (now.st_uid, now.st_gid) == (wanted.uid, wanted.gid)
                        {
                            return Ok(mode);
                        }
                    }
                }
                Access::Private => {}
            }
        }
        problems.0 |= PRIVATE;
        let private = private_mode(wanted);
        // Mask any ACL that could not be removed before attempting removal again.
        let changed = set_mode(file, private);
        let _removed = restore::clear_acl(fd, ACCESS);
        if changed.is_err() {
            // The caller applies the usual read-back and wider-mode policy.
            rustix::fs::fstat(file)?;
        }
        Ok(private)
    }
}

fn give_missing_access(
    file: &File,
    mode: u32,
    limited: u32,
    value: &[u8],
    owner: (u32, u32),
) -> Result<bool> {
    let fd = file.as_fd();
    // Confirm the new ACL with no named grants before opening its mask.
    let narrowed = restore::access_with_mode(value, mode & 0o700);
    if !restore::write_acl(fd, ACCESS, &narrowed) {
        return Ok(false);
    }
    if restore::acl_matches(fd, ACCESS, Some(&narrowed))
        && set_mode(file, mode).is_ok()
        && restore::acl_matches(fd, ACCESS, Some(value))
        && rustix::fs::fstat(file)
            .is_ok_and(|now| permissions_of(&now) == mode && (now.st_uid, now.st_gid) == owner)
    {
        return Ok(true);
    }
    set_mode(file, limited & 0o700)?;
    anyhow::ensure!(
        restore::clear_acl(fd, ACCESS),
        "cannot remove the unconfirmed access ACL"
    );
    Ok(false)
}

fn invalid_set_read(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::InvalidQuery | rusqlite::Error::InvalidColumnType(..))
    )
}

enum Access<'a> {
    Mode,
    Recorded(&'a [u8]),
    Private,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Fill {
    Same,
    Added,
    Local,
    Refused,
}

impl Fill {
    fn note(self, problems: &mut Problems, refusal: u16) {
        problems.0 |= match self {
            Self::Same | Self::Added => 0,
            Self::Local => DIFFERENT_ACL,
            Self::Refused => refusal,
        };
    }
}

fn private_mode(wanted: &Attributes) -> u32 {
    wanted.mode & 0o700
}

pub(super) fn clear_inherited(fd: BorrowedFd<'_>) -> bool {
    restore::clear_acl(fd, ACCESS) & restore::clear_acl(fd, DEFAULT)
}

#[cfg(test)]
#[test]
fn metadata_notice_counts_every_entry_but_shows_only_four_escaped_paths() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

    let notices = Notices::default();
    for index in b'1'..=b'6' {
        let path = [b'/', index, 0xff];
        notices.note(Path::new(OsStr::from_bytes(&path)), Problems(PLAIN));
    }
    let warnings = notices.warnings();
    assert_eq!(warnings.len(), 1);
    let warning = warnings.join("");
    assert!(warning.contains("(6)"), "{warning}");
    for index in b'1'..=b'4' {
        let path = [b'/', index, 0xff];
        assert!(
            warning.contains(&escaped_path(Path::new(OsStr::from_bytes(&path)))),
            "{warning}"
        );
    }
    assert!(
        !warning.contains("/5") && !warning.contains("/6"),
        "{warning}"
    );
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn a_volume_that_refuses_an_access_acl_gets_an_owner_only_mode() -> Result<()> {
    use crate::engine::restore::tests::extended::{named_acl, wire};

    let file = tempfile::tempfile()?;
    let stat = rustix::fs::fstat(&file)?;
    let wanted = Attributes {
        mode: 0o4640,
        uid: stat.st_uid,
        gid: stat.st_gid,
        ..Attributes::default()
    };
    let data = wire(1, ACCESS, &named_acl(6));
    let metadata = Metadata {
        record: RestoreAttributes {
            state: 1,
            access: 2,
            system: 1,
            ..RestoreAttributes::default()
        },
        set: Set::checked(data, 1, wanted.mode, true, false)?,
        invalid: false,
        unread: false,
    };
    let mut problems = Problems::default();
    let mode = restore::REFUSE_ACL_WRITE.with(|refuse| {
        refuse.set(true);
        let result = metadata.set_access(&file, &wanted, &stat, &mut problems);
        refuse.set(false);
        result
    })?;
    assert_eq!(mode, 0o600);
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o600);
    assert_eq!(problems.0, PRIVATE);
    Ok(())
}
