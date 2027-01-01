//! Restore policy for the catalog's extended metadata, independent of names.

use super::{
    AttributeFailure,
    output::{mode_for, permissions_of, set_mode},
};
use crate::{
    db::sqlite::{RestoreAttributes, RestoreEntry},
    utils::{
        attributes::{
            self,
            encoding::{PROTECTED, XATTR},
            restore::{self, Acl, Set, Slot},
        },
        format::escaped_path,
        stat::Attributes,
    },
};
use anyhow::{Context as _, Result};
use std::{
    collections::BTreeMap,
    fs::File,
    os::fd::{AsFd, BorrowedFd},
    path::{Path, PathBuf},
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
pub(super) fn link_metadata(
    entry: &RestoreEntry,
    system: crate::utils::file_flags::System,
) -> InodeMetadata {
    let record = entry.extended;
    let mut wanted = entry.attributes;
    wanted.flags = wanted.flags.for_comparison(system);
    let access = match i64::from(record.access) {
        0 | attributes::ABSENT => AccessOutcome::Mode,
        attributes::RECORDED
            if !record.carried && (record.system == attributes::SYSTEM || restore::POSIX) =>
        {
            AccessOutcome::Recorded
        }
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
pub(super) struct Problems(u32);

const PLAIN: u32 = 1;
const ACCESS_LOST: u32 = 2;
const DEFAULT_LOST: u32 = 4;
const INVALID: u32 = 8;
const OMITTED: u32 = 16;
const DIFFERENT_PLAIN: u32 = 32;
const DIFFERENT_ACL: u32 = 64;
pub(super) const SPLIT: Problems = Problems(128);
const INCOMPLETE: u32 = 256;
const CORRECTED_PLAIN: u32 = 512;
const CORRECTED_ACL: u32 = 1024;
const UNREAD: u32 = 2048;
const PRIVATE: u32 = 4096;
const INDIRECT_UNREAD: u32 = 8192;
// A macOS volume without ACL support gets the plain-permissions notice only.
const ACCESS_UNSUPPORTED: u32 = 16384;

const CAPABILITY: u32 = 1 << 15;
const SECURITY: u32 = 1 << 16;
const TRUSTED: u32 = 1 << 17;
const SYSTEM_ATTR: u32 = 1 << 18;
const CAPABILITY_APART: u32 = 1 << 19;
const PROTECTED_UNREAD: u32 = 1 << 20;
const PROTECTED_SKIPS: u32 = CAPABILITY | SECURITY | TRUSTED | SYSTEM_ATTR;

const KINDS: [(u32, &str); 20] = [
    (PLAIN, "plain attributes could not be given"),
    (CAPABILITY, "file capabilities could not be given"),
    (SECURITY, "security attributes could not be given"),
    (TRUSTED, "trusted attributes could not be given"),
    (SYSTEM_ATTR, "system attributes could not be given"),
    (ACCESS_LOST, "access ACL could not be given"),
    (
        PRIVATE,
        "access ACL could not be given: safe plain permissions used",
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
    (
        CAPABILITY_APART,
        "hard-link names with a different or unconfirmed file capability were kept apart",
    ),
    (INCOMPLETE, "the source recorded incomplete attributes"),
    (CORRECTED_PLAIN, "existing plain attributes corrected"),
    (CORRECTED_ACL, "existing ACL corrected"),
    (UNREAD, "attribute set could not be read"),
    (
        INDIRECT_UNREAD,
        "stored attribute values could not be restored",
    ),
    (
        PROTECTED_UNREAD,
        "stored protected attribute values could not be read for comparison",
    ),
];

impl Problems {
    fn protected_missing(&mut self, name: &[u8]) {
        self.0 |= if name == attributes::CAPABILITY_NAME {
            CAPABILITY
        } else if name.starts_with(b"security.") {
            SECURITY
        } else if name.starts_with(b"trusted.") {
            TRUSTED
        } else {
            SYSTEM_ATTR
        };
    }

    pub(super) fn differs(self) -> bool {
        self.0 & (DIFFERENT_PLAIN | DIFFERENT_ACL) != 0
    }

    pub(super) fn left_alone(self) -> Self {
        Self(
            self.0
                & (DIFFERENT_PLAIN
                    | DIFFERENT_ACL
                    | INVALID
                    | UNREAD
                    | OMITTED
                    | INCOMPLETE
                    | PROTECTED_UNREAD),
        )
    }

    pub(super) fn corrected(self, compared: Self) -> Self {
        let mut result = self.0 | (compared.0 & PROTECTED_UNREAD);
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

    pub(super) fn note_private(&mut self) {
        self.0 |= PRIVATE;
    }

    pub(super) fn note_different_acl(&mut self) {
        self.0 |= DIFFERENT_ACL;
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

    pub(super) fn kept_apart(&mut self) {
        self.0 |= SPLIT.0;
    }

    pub(super) fn note_capability_apart(&mut self) {
        self.0 |= CAPABILITY_APART;
    }

    pub(super) fn capability_apart(self) -> bool {
        self.0 & CAPABILITY_APART != 0
    }

    pub(super) fn split(self) -> bool {
        self.0 & (SPLIT.0 | CAPABILITY_APART) != 0
    }

    pub(super) fn set_unavailable(self) -> bool {
        self.0 & (INVALID | UNREAD) != 0
    }

    pub(super) fn with_capture(self, record: RestoreAttributes) -> Self {
        Self((self.0 & !INCOMPLETE) | if record.missing != 0 { INCOMPLETE } else { 0 })
    }
}

#[derive(Clone, Default)]
struct UnreadAttributes {
    set: bool,
    values: Vec<UnreadValue>,
}

pub(super) type UnreadValue = (u8, Vec<u8>, AttributeFailure);

#[derive(Default)]
pub(super) struct Notices {
    general: Mutex<[(usize, Vec<String>); KINDS.len()]>,
    unread: Mutex<BTreeMap<PathBuf, UnreadAttributes>>,
}

impl Notices {
    pub(super) fn report_unread(&self, report: &mut super::RestoreReport) {
        let mut all = self.unread.lock().unwrap_or_else(PoisonError::into_inner);
        for (path, failure) in std::mem::take(&mut *all) {
            report.unread_attribute_values.extend(
                failure
                    .values
                    .into_iter()
                    .map(|(kind, name, failure)| (path.clone(), kind, name, failure)),
            );
            if failure.set {
                report.unread_attribute_sets.push(path);
            }
        }
    }

    pub(super) fn note_unread(&self, path: &Path, metadata: &Metadata) {
        let mut all = self.unread.lock().unwrap_or_else(PoisonError::into_inner);
        if metadata.record.id.is_some() && metadata.invalid {
            // A failed lookup or decode cannot settle the previous item failures.
            all.entry(path.to_path_buf()).or_default().set = true;
        } else if metadata.indirect_unread.is_empty() && metadata.inline_unapplied.is_empty() {
            all.remove(path);
        } else {
            all.insert(
                path.to_path_buf(),
                UnreadAttributes {
                    set: false,
                    values: metadata
                        .indirect_unread
                        .iter()
                        .chain(&metadata.inline_unapplied)
                        .cloned()
                        .collect(),
                },
            );
        }
    }

    pub(super) fn note_unapplied(&self, path: &Path, values: Vec<UnreadValue>) {
        if !values.is_empty() {
            let mut all = self.unread.lock().unwrap_or_else(PoisonError::into_inner);
            all.entry(path.to_path_buf())
                .or_default()
                .values
                .extend(values);
        }
    }

    pub(super) fn copy_unread(&self, from: &Path, to: &Path) {
        let mut all = self.unread.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(failure) = all.get(from).cloned() {
            all.insert(to.to_path_buf(), failure);
        } else {
            all.remove(to);
        }
    }

    pub fn note(&self, path: &Path, problems: Problems) {
        if problems.0 == 0 {
            return;
        }
        let mut entries = self.general.lock().unwrap_or_else(PoisonError::into_inner);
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
        let entries = self.general.lock().unwrap_or_else(PoisonError::into_inner);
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
#[allow(clippy::struct_excessive_bools)] // independent findings about one set
pub(super) struct Metadata {
    record: RestoreAttributes,
    set: Set,
    /// An ACL was saved that can deny what no mode can.
    denying: bool,
    invalid: bool,
    omitted: bool,
    unread: bool,
    unloaded: bool,
    pub(super) indirect_unread: Vec<UnreadValue>,
    inline_unapplied: Vec<UnreadValue>,
    protected_unavailable: Problems,
}

impl Metadata {
    /// What stands for the metadata of an entry where it could not be loaded.
    /// It may have had an access ACL, so every rule for a lost one applies.
    /// Nothing is settled from it.
    pub(super) fn unloaded() -> Self {
        Self {
            invalid: true,
            unloaded: true,
            ..Self::default()
        }
    }

    pub(super) fn is_unloaded(&self) -> bool {
        self.unloaded
    }

    pub(super) fn unapplied(&self, problems: Problems) -> Vec<UnreadValue> {
        let mut values: Vec<_> = self
            .set
            .refused_indirect()
            .into_iter()
            .map(|name| (1, name, AttributeFailure::Unapplied))
            .chain(
                self.set
                    .refused_inline()
                    .into_iter()
                    .map(|name| (1, name, AttributeFailure::InlineUnapplied)),
            )
            .collect();
        for (slot, bits) in [
            (Slot::Access, ACCESS_LOST | PRIVATE),
            (Slot::Default, DEFAULT_LOST),
        ] {
            if self.record.system == attributes::SYSTEM
                && problems.0 & bits != 0
                && !(slot == Slot::Access && problems.0 & ACCESS_UNSUPPORTED != 0)
                && let Some(acl) = self.set.acl(slot)
            {
                values.push((acl.kind, Vec::new(), AttributeFailure::InlineUnapplied));
            }
        }
        values
    }

    pub async fn load(
        record: RestoreAttributes,
        reader: &super::stream::ChunkReader<'_>,
        context: Option<&super::Context<'_>>,
        hash: Option<[u8; 32]>,
        mode: u32,
    ) -> Result<Self> {
        let access = i64::from(record.access) == attributes::RECORDED;
        let default = i64::from(record.default) == attributes::RECORDED;
        if record == RestoreAttributes::default() {
            return Ok(Self::default());
        }
        let mut unread = false;
        let mut unsupported = false;
        let mut denying = false;
        let mut indirect_unread = Vec::new();
        let mut inline_unapplied = Vec::new();
        let mut protected_unavailable = Problems::default();
        let set = match (record.id, hash) {
            (Some(id), Some(hash)) => {
                let catalog = reader.catalog;
                let stored = catalog.restore_attribute_set(id, hash).or_else(|err| {
                    if invalid_set_read(&err) {
                        Err(err)
                    } else {
                        catalog.restore_attribute_set(id, hash)
                    }
                });
                unread = stored.as_ref().is_err_and(|err| !invalid_set_read(err));
                match stored {
                    Ok(stored) => {
                        let loaded = load_items(
                            reader,
                            context,
                            &stored.data,
                            stored.bindings,
                            record.system,
                            mode,
                        )
                        .await?;
                        if let Some(loaded) = loaded {
                            unsupported = loaded.omitted;
                            denying = loaded.denying;
                            indirect_unread = loaded.indirect_unread;
                            inline_unapplied = loaded.inline_unapplied;
                            protected_unavailable = loaded.protected_unavailable;
                            Some(loaded.set)
                        } else {
                            None
                        }
                    }
                    Err(_) => None,
                }
            }
            (None, _) if !access && !default => Some(Set::default()),
            _ => None,
        };
        Ok(Self {
            record,
            denying,
            invalid: set.is_none(),
            omitted: unsupported,
            unread,
            unloaded: false,
            indirect_unread,
            inline_unapplied,
            protected_unavailable,
            set: set.unwrap_or_default(),
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn test_capability(bytes: &[u8]) -> Result<Self> {
        let item = attributes::encoding::catalog::Item {
            kind: PROTECTED,
            name: attributes::CAPABILITY_NAME,
            size: bytes.len() as u64,
            value: Some(bytes),
        };
        let (encoded, omitted) =
            attributes::encoding::catalog::native(&[item], attributes::SYSTEM, 0);
        anyhow::ensure!(omitted.is_empty());
        Ok(Self {
            record: RestoreAttributes {
                state: u8::try_from(attributes::COMPLETE)?,
                access: u8::try_from(attributes::ABSENT)?,
                system: attributes::SYSTEM,
                ..RestoreAttributes::default()
            },
            set: Set::supported(encoded, None)?,
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub(super) fn test_whole(acl: Acl<'_>, mode: u32) -> Result<Self> {
        let item = attributes::encoding::catalog::Item {
            kind: acl.kind,
            name: &[],
            size: acl.value.len() as u64,
            value: Some(acl.value),
        };
        let system = attributes::SYSTEM;
        let (encoded, omitted) = attributes::encoding::catalog::native(&[item], system, mode);
        anyhow::ensure!(omitted.is_empty());
        Ok(Self {
            record: RestoreAttributes {
                state: u8::try_from(attributes::COMPLETE)?,
                access: u8::try_from(attributes::RECORDED)?,
                default: u8::try_from(attributes::ABSENT)?,
                system,
                id: Some(1),
                ..RestoreAttributes::default()
            },
            set: Set::supported(encoded, None)?,
            denying: true,
            ..Self::default()
        })
    }

    #[cfg(test)]
    pub(super) fn test_native_value(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.set.test_value(name)
    }

    fn problems(&self) -> Problems {
        let mut bits = self.protected_unavailable.0;
        if self.invalid {
            bits |= if self.unread { UNREAD } else { INVALID };
        }
        if !self.indirect_unread.is_empty() {
            bits |= INDIRECT_UNREAD;
        }
        if self.omitted || self.set.omitted() {
            bits |= OMITTED;
        }
        if self.record.missing != 0 {
            bits |= INCOMPLETE;
        }
        Problems(bits)
    }

    fn check_plain(&self) -> bool {
        !self.invalid && !self.uncaptured() && self.record.system == attributes::SYSTEM
    }

    fn complete(&self) -> bool {
        self.check_plain()
            && i64::from(self.record.state) == attributes::COMPLETE
            && !self.omitted
            && self.indirect_unread.is_empty()
    }

    /// Whether the record had, or may have had, an ACL in `slot`. An entry that
    /// nobody looked at, and one seen without an ACL, did not.
    fn had(&self, slot: Slot) -> bool {
        let state = match slot {
            Slot::Access => self.record.access,
            Slot::Default => self.record.default,
        };
        self.unloaded || !matches!(i64::from(state), 0 | attributes::ABSENT)
    }

    fn lost(&self, slot: Slot) -> bool {
        let state = match slot {
            Slot::Access => self.record.access,
            Slot::Default => self.record.default,
        };
        self.had(slot)
            && (i64::from(state) != attributes::RECORDED
                || self.record.carried
                || self.invalid
                || self.record.system != attributes::SYSTEM
                || self.set.acl(slot).is_none())
    }

    fn access(&self, wanted: &Attributes, stat: &rustix::fs::Stat) -> Access<'_> {
        let state = i64::from(self.record.access);
        if self.invalid || self.lost(Slot::Access) {
            Access::Private
        } else if state != attributes::RECORDED {
            Access::Mode
        } else if (stat.st_uid, stat.st_gid) == (wanted.uid, wanted.gid)
            && let Some(value) = self.set.acl(Slot::Access)
        {
            Access::Recorded(value)
        } else {
            Access::Private
        }
    }

    fn default_acl(&self) -> Option<Acl<'_>> {
        (i64::from(self.record.default) == attributes::RECORDED && !self.lost(Slot::Default))
            .then(|| self.set.acl(Slot::Default))
            .flatten()
    }

    /// The mode a directory is held to as long as it does not have the ACL
    /// that the record had, or may have had: also one that was lost since, and
    /// one whose record could not be loaded. Any other entry keeps `mode`.
    /// What another ACL that it has may give, [`Self::wider_access_acl`] says.
    pub fn mode_without_acl(
        &self,
        fd: BorrowedFd<'_>,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
        mode: u32,
    ) -> u32 {
        let had = self.had(Slot::Access);
        if self.denying && !self.matches_whole(fd, wanted, stat)
            || had && !restore::acl_present(fd, Slot::Access)
        {
            mode & self.fallback_mode(wanted, stat)
        } else if had && self.lost(Slot::Access) {
            // The ACL that is there cannot be compared with a lost one, nor
            // with one of another system.
            mode & private_mode(wanted)
        } else {
            mode
        }
    }

    pub fn uncaptured(&self) -> bool {
        self.record.state == 0
    }

    pub(super) fn link_capability_matches(&self, file: &File) -> bool {
        self.set.link_capability_matches(file.as_fd())
    }

    /// Whether the access ACL that is there gives somebody more than the one
    /// on record, with the mode it has or `at` another one. Unknown and
    /// unsupported kinds do not establish a grant.
    pub fn wider_access_acl(
        &self,
        fd: BorrowedFd<'_>,
        at: Option<u32>,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
    ) -> bool {
        if self.uncaptured()
            || !restore::POSIX
            // Without an ACL, a record of another system is a mode like any.
            || (self.record.system != attributes::SYSTEM
                && i64::from(self.record.access) != attributes::ABSENT)
            || self.invalid
            || self.lost(Slot::Access)
        {
            return false;
        }
        let recorded = self.set.acl(Slot::Access);
        restore::acl_grants_more(
            fd,
            at,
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
        if self.uncaptured() {
            if whole_access(fd).is_ok_and(|acl| acl.is_some()) {
                problems.0 |= DIFFERENT_ACL;
            }
            if !self.denying {
                return (None, problems);
            }
        }
        if rustix::process::geteuid().is_root() {
            if self.check_plain()
                && self
                    .set
                    .inspect_protected(fd, |name| problems.protected_missing(name))
            {
                problems.0 |= PROTECTED_UNREAD;
            }
        } else {
            problems.0 &= !PROTECTED_SKIPS;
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
                if !restore::acl_absent(fd, Slot::Access) {
                    problems.0 |= DIFFERENT_ACL;
                }
                None
            }
            Access::Recorded(value) if !restore::acl_unsupported(fd, value) => {
                if !(if directory {
                    restore::same_access(fd, value)
                } else {
                    restore::acl_matches(fd, Slot::Access, Some(value))
                }) {
                    problems.0 |= DIFFERENT_ACL;
                }
                None
            }
            access @ (Access::Private | Access::Recorded(_)) => {
                problems.0 |= if directory { ACCESS_LOST } else { PRIVATE };
                if matches!(access, Access::Recorded(acl) if acl.kind == attributes::encoding::MACOS_ACL)
                {
                    problems.0 |= ACCESS_UNSUPPORTED;
                }
                if !restore::acl_absent(fd, Slot::Access) {
                    problems.0 |= DIFFERENT_ACL;
                }
                Some(self.fallback_mode(wanted, stat))
            }
        };
        if directory {
            if self.lost(Slot::Default) {
                problems.0 |= DEFAULT_LOST;
            }
            if !restore::acl_matches(fd, Slot::Default, self.default_acl()) {
                problems.0 |= DIFFERENT_ACL;
            }
        }
        (mode, problems)
    }

    pub fn probe_plain(&self, file: BorrowedFd<'_>, stage: BorrowedFd<'_>) -> bool {
        if let Some(value) = self.set.acl(Slot::Access)
            && !self.lost(Slot::Access)
            && !restore::acl_absent(file, Slot::Access)
            && (value.whole()
                || !(restore::write_acl(stage, value) && restore::open_acl_to_owner(stage)))
        {
            return false;
        }
        let (matches, refused) = self.set.plain_matches(file, self.complete(), Some(stage));
        matches && refused
    }

    fn give_acl(&self, fd: BorrowedFd<'_>, acl: Acl<'_>, problems: &mut Problems) -> Result<bool> {
        let (given, plain) = self.set.write_priority_acl(fd, acl)?;
        if !plain {
            problems.0 |= PLAIN;
        }
        Ok(given)
    }

    pub(super) fn matches_whole(
        &self,
        fd: BorrowedFd<'_>,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
    ) -> bool {
        matches!(self.access(wanted, stat), Access::Recorded(acl) if acl.whole()
            && restore::acl_matches(fd, Slot::Access, Some(acl)))
    }

    pub(super) fn recorded_whole(
        &self,
        actual: Acl<'_>,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
    ) -> bool {
        matches!(self.access(wanted, stat), Access::Recorded(expected)
            if expected.whole() && expected == actual)
    }

    pub(super) fn uses_whole(&self) -> bool {
        self.denying
    }

    pub(super) fn late_file_acl(&self) -> bool {
        !self.lost(Slot::Access) && self.set.acl(Slot::Access).is_some_and(Acl::denies_delete)
    }

    pub(super) fn blocks_staging(&self) -> bool {
        !self.lost(Slot::Access) && self.set.acl(Slot::Access).is_some_and(Acl::blocks_staging)
    }

    /// Close first: macOS can grant access through the list even with a
    /// private mode, and removing a list can lift a denial.
    pub(super) fn close_whole(file: &File, wanted: &Attributes) -> Result<u32> {
        let stat = rustix::fs::fstat(file)?;
        let mode = whole_private_mode(wanted, &stat);
        let closed = permissions_of(&stat);
        if closed != mode {
            set_mode(file, mode)?;
        }
        anyhow::ensure!(
            permissions_of(&rustix::fs::fstat(file)?) & !mode == 0
                && restore::clear_acl(file.as_fd(), Slot::Access)
                && permissions_of(&rustix::fs::fstat(file)?) & !mode == 0,
            "its inherited or unapplied access ACL could not be made private"
        );
        Ok(mode)
    }

    /// The file is private, and plain attributes, ownership and times have
    /// already been given. The list sets the mode on `NFSv4` volumes.
    pub(super) fn finish_whole(
        &self,
        file: &File,
        wanted: &Attributes,
        problems: &mut Problems,
        withheld: bool,
    ) -> Result<u32> {
        let stat = rustix::fs::fstat(file)?;
        let mode = wanted.mode & 0o7777;
        let access = self.access(wanted, &stat);
        if !withheld
            && let Access::Recorded(acl) = access
            && acl.whole()
            && restore::write_acl(file.as_fd(), acl)
            && (acl.kind != attributes::encoding::MACOS_ACL
                || (restore::acl_matches(file.as_fd(), Slot::Access, Some(acl))
                    && set_mode(file, mode).is_ok()))
            && let Ok(now) = rustix::fs::fstat(file)
            && permissions_of(&now) == mode
            && self.matches_whole(file.as_fd(), wanted, &now)
        {
            return Ok(mode);
        }
        problems.note_private();
        if let Access::Recorded(acl) = access
            && acl.kind == attributes::encoding::MACOS_ACL
            && restore::acl_unsupported(file.as_fd(), acl)
        {
            problems.0 |= ACCESS_UNSUPPORTED;
        }
        Self::close_whole(file, wanted)
    }

    pub(super) fn protected(
        &self,
        file: &File,
        wanted: &Attributes,
        owner: bool,
        preserve: bool,
        problems: &mut Problems,
    ) -> Result<bool> {
        let root = owner && rustix::process::geteuid().is_root();
        if preserve && !root {
            problems.0 &= !PROTECTED_SKIPS;
            return Ok(false);
        }
        if !self.set.has_protected() {
            return Ok(false);
        }
        let stat = rustix::fs::fstat(file)?;
        let eligible = protected_eligible(root, wanted, &stat)
            && !self.record.carried
            && !problems.access_fallback();
        self.set.write_protected(
            file.as_fd(),
            eligible,
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::RegularFile,
            preserve,
            |name| problems.protected_missing(name),
        )
    }

    pub(super) fn drop_protected(
        &self,
        file: &File,
        wanted: &Attributes,
        problems: &mut Problems,
    ) -> Result<()> {
        if self.set.has_protected()
            && rustix::process::geteuid().is_root()
            && protected_eligible(true, wanted, &rustix::fs::fstat(file)?)
            && self.check_plain()
        {
            self.set
                .clear_protected(file.as_fd(), |name| problems.protected_missing(name))?;
        }
        Ok(())
    }

    pub fn write_plain(&self, fd: BorrowedFd<'_>, existing: bool) -> Result<Problems> {
        let mut problems = self.problems();
        if self.check_plain() && !self.set.write_plain(fd, existing && self.complete())? {
            problems.0 |= PLAIN;
        }
        Ok(problems)
    }

    pub fn fill_plain(&self, fd: BorrowedFd<'_>) -> Result<(Problems, bool)> {
        let mut problems = self.problems();
        let mut added = false;
        if self.check_plain() {
            let (new, different, refused) = self.set.fill_plain(fd)?;
            added = new;
            if different {
                problems.0 |= DIFFERENT_PLAIN;
            }
            if refused {
                problems.0 |= PLAIN;
            }
        }
        Ok((problems, added))
    }

    pub fn write_default(&self, fd: BorrowedFd<'_>, problems: &mut Problems) -> Result<()> {
        if self.uncaptured() {
            return Ok(());
        }
        let given = match self.default_acl() {
            Some(value) => {
                if restore::acl_matches(fd, Slot::Default, Some(value))
                    || (self.give_acl(fd, value, problems)?
                        && restore::acl_matches(fd, Slot::Default, Some(value)))
                {
                    true
                } else {
                    restore::clear_acl(fd, Slot::Default);
                    false
                }
            }
            None => restore::clear_acl(fd, Slot::Default) && !self.lost(Slot::Default),
        };
        if !given {
            problems.0 |= DEFAULT_LOST;
        }
        Ok(())
    }

    pub fn fill_directory(
        &self,
        file: &File,
        wanted: &Attributes,
        stat: &rustix::fs::Stat,
        found: u32,
        already: bool,
    ) -> Result<(u32, Problems, bool)> {
        let fd = file.as_fd();
        let (mut problems, mut added) = self.fill_plain(fd)?;
        let default = Self::fill_acl(
            fd,
            Slot::Default,
            self.default_acl(),
            self.lost(Slot::Default),
        );
        default.note(&mut problems, DEFAULT_LOST);
        added |= default == Fill::Added;
        let mode = mode_for(wanted, stat.st_uid, stat.st_gid);
        let absent = restore::acl_absent(fd, Slot::Access);
        let access = self.access(wanted, stat);
        let unknown =
            matches!(access, Access::Private) || !absent && !restore::acl_present(fd, Slot::Access);
        let mut limited = mode & (found | 0o7700);
        if unknown {
            limited &= !0o6000;
        }
        // Left without its ACL, whatever it has instead.
        let refused = self.mode_without_acl(fd, wanted, stat, limited);
        let refused = closed_with_its_mask(fd, found, refused);
        let (target, outcome) = match access {
            Access::Mode if absent => (mode, Fill::Same),
            // It had it when it was found, and nobody took it away since.
            Access::Recorded(value) if already && restore::same_access(fd, value) => {
                (mode, Fill::Same)
            }
            Access::Recorded(value) if absent => {
                if give_missing_access(file, mode, limited, value, (wanted.uid, wanted.gid))? {
                    (mode, Fill::Added)
                } else {
                    (refused & !0o6000, Fill::Refused)
                }
            }
            Access::Private if absent => (refused, Fill::Refused),
            // The ACL stays, but it opens nothing that the record kept closed.
            _ if self.wider_access_acl(fd, Some(refused), wanted, stat) => {
                (refused & 0o1700, Fill::Local)
            }
            Access::Mode | Access::Recorded(_) | Access::Private => (refused, Fill::Local),
        };
        outcome.note(&mut problems, ACCESS_LOST);
        if outcome != Fill::Added && permissions_of(&rustix::fs::fstat(file)?) != target {
            set_mode(file, target)?;
        }
        Ok((target, problems, added || outcome == Fill::Added))
    }

    fn fill_acl(fd: BorrowedFd<'_>, slot: Slot, expected: Option<Acl<'_>>, unknown: bool) -> Fill {
        if unknown {
            return if restore::acl_absent(fd, slot) {
                Fill::Refused
            } else {
                Fill::Local
            };
        }
        if restore::acl_matches(fd, slot, expected) {
            return Fill::Same;
        }
        if !restore::acl_absent(fd, slot) {
            return Fill::Local;
        }
        if let Some(value) = expected
            && restore::write_acl(fd, value)
        {
            if restore::acl_matches(fd, slot, Some(value)) {
                return Fill::Added;
            }
            restore::clear_acl(fd, slot);
        }
        Fill::Refused
    }

    /// Whether the entry has the access ACL on record, or had it before a
    /// stopped restore closed it. To be asked before it is closed.
    pub(super) fn has_access(&self, fd: BorrowedFd<'_>) -> bool {
        self.set
            .acl(Slot::Access)
            .is_some_and(|acl| restore::same_access(fd, acl))
    }

    fn captured_access(&self) -> bool {
        !self.invalid
            && !self.record.carried
            && i64::from(self.record.access) == attributes::RECORDED
    }

    /// Without the ACL that said so, a mode must not let in anybody the ACL
    /// may have kept out.
    fn fallback_mode(&self, wanted: &Attributes, stat: &rustix::fs::Stat) -> u32 {
        if self.captured_access() && !self.denying {
            let mut plain = *wanted;
            plain.mode = match self.set.acl(Slot::Access).and_then(restore::plain_fallback) {
                Some(bits) => (plain.mode & !0o6077) | bits,
                None => plain.mode & !0o6070,
            };
            mode_for(&plain, stat.st_uid, stat.st_gid)
        } else if self.denying {
            whole_private_mode(wanted, stat)
        } else {
            private_mode(wanted)
        }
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
        let absent = restore::acl_absent(fd, Slot::Access);
        if !absent && stat.st_mode & 0o077 != 0 {
            // Do not unmask an existing ACL's owning-group entry when removing it.
            set_mode(file, permissions_of(stat) & 0o700)?;
        }
        if absent || restore::clear_acl(fd, Slot::Access) {
            match access {
                Access::Mode => {
                    set_mode(file, mode)?;
                    return Ok(mode);
                }
                Access::Recorded(value) => {
                    if self.give_acl(fd, value, problems)?
                        && set_mode(file, mode).is_ok()
                        && restore::acl_matches(fd, Slot::Access, Some(value))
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
            // Only widen to the safe plain mode after removing any ACL left
            // by the failed application.
            // Closed first: without the ACL its mask is what the group has.
            if (restore::acl_absent(fd, Slot::Access)
                || set_mode(file, private_mode(wanted)).is_ok())
                && restore::clear_acl(fd, Slot::Access)
            {
                let fallback = self.fallback_mode(wanted, stat);
                set_mode(file, fallback)?;
                problems.0 |= PRIVATE;
                return Ok(fallback);
            }
        }
        problems.0 |= PRIVATE;
        let private = private_mode(wanted);
        // Mask any ACL that could not be removed before attempting removal again.
        let changed = set_mode(file, private);
        if changed.is_ok() {
            let _removed = restore::clear_acl(fd, Slot::Access);
        } else {
            // Not without its mask: the group would have what that kept closed.
            // The caller applies the usual read-back and wider-mode policy.
            rustix::fs::fstat(file)?;
        }
        Ok(private)
    }
}

struct LoadedItems {
    set: Set,
    denying: bool,
    omitted: bool,
    indirect_unread: Vec<UnreadValue>,
    inline_unapplied: Vec<UnreadValue>,
    protected_unavailable: Problems,
}

async fn load_items(
    reader: &super::stream::ChunkReader<'_>,
    context: Option<&super::Context<'_>>,
    data: &[u8],
    bindings: Vec<(u32, crate::utils::hash::ContentId)>,
    system: u8,
    mode: u32,
) -> Result<Option<LoadedItems>> {
    use crate::utils::attributes::encoding::catalog;
    let Ok(mut items) = catalog::read(data) else {
        return Ok(None);
    };
    let root = rustix::process::geteuid().is_root();
    let skip_protected = !root && reader.existing.is_some();
    let mut unavailable = Vec::new();
    let mut values = Vec::new();
    let mut omitted = false;
    let mut protected_unavailable = Problems::default();
    let mut scratch = None;
    let mut offset = 0_u64;
    for (index, id) in bindings {
        let Some(item) = items.get(index as usize) else {
            return Ok(None);
        };
        if skip_protected && item.kind == PROTECTED {
            continue;
        }
        let Some(name) = catalog::native_name(item, system).filter(|_| {
            // A resource fork may be larger. A protected value is held in memory.
            (item.kind == XATTR
                || (root
                    && item.kind == PROTECTED
                    && item.size <= attributes::encoding::INDIRECT_BYTES as u64))
                && system == attributes::SYSTEM
        }) else {
            if item.kind == PROTECTED {
                protected_unavailable.protected_missing(item.name);
            } else {
                omitted = true;
                unavailable.push((item.kind, item.name.to_vec(), AttributeFailure::Unapplied));
            }
            continue;
        };
        let end = offset
            .checked_add(item.size)
            .context("Attribute scratch offset overflow")?;
        let file = match &mut scratch {
            Some(file) => file,
            none => none.insert(reader.attribute_scratch()?),
        };
        let local = match reader.existing.filter(|_| item.kind == XATTR) {
            Some(existing) => read_existing_value(
                existing,
                name,
                item.size,
                id,
                reader.key_material.1,
                file,
                offset,
            )?,
            None => false,
        };
        let failure = if local {
            None
        } else {
            read_indirect(reader, context, id, item.size, file, offset).await?
        };
        if let Some(failure) = failure {
            unavailable.push((item.kind, item.name.to_vec(), failure));
        } else {
            values.push(restore::Indirect::new(
                item.kind,
                name.to_vec(),
                item.name.to_vec(),
                offset,
                item.size,
            ));
            offset = end;
        }
    }
    if skip_protected {
        // An unprivileged restore can still compare an inline capability
        // before giving the existing inode another name.
        items.retain(|item| item.kind != PROTECTED || item.name == attributes::CAPABILITY_NAME);
    }
    let (bytes, omitted_inline) = catalog::native(&items, system, mode);
    let mut inline_unapplied = Vec::new();
    for (kind, name) in omitted_inline {
        if kind == PROTECTED {
            protected_unavailable.protected_missing(&name);
        } else {
            inline_unapplied.push((kind, name, AttributeFailure::InlineUnapplied));
        }
    }
    Ok(Set::supported(bytes, scratch.map(|file| (file, values)))
        .ok()
        .map(|set| LoadedItems {
            set,
            denying: items.iter().any(catalog::denying_acl),
            omitted: omitted || !inline_unapplied.is_empty(),
            indirect_unread: unavailable,
            inline_unapplied,
            protected_unavailable,
        }))
}

fn read_existing_value(
    existing: &File,
    name: &[u8],
    size: u64,
    id: crate::utils::hash::ContentId,
    naming_key: &crate::engine::seal::SealKeys,
    scratch: &mut File,
    offset: u64,
) -> Result<bool> {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    let Ok(mut input) = attributes::read_native(existing.as_fd(), name, size) else {
        return Ok(false);
    };
    let Some(mut hasher) = naming_key.hasher(id) else {
        return Ok(false);
    };
    scratch
        .seek(SeekFrom::Start(offset))
        .context("cannot seek attribute scratch")?;
    let mut buffer = zeroize::Zeroizing::new(vec![0; crate::utils::attributes::resource::BLOCK]);
    let mut remaining = size;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64))?;
        let bytes = buffer.split_at_mut(count).0;
        if input.read_exact(bytes).is_err() {
            return Ok(false);
        }
        hasher.update(bytes);
        scratch
            .write_all(bytes)
            .context("cannot write attribute scratch")?;
        remaining -= count as u64;
    }
    Ok(hasher.matches(id))
}

#[cfg(test)]
#[test]
fn a_native_value_is_reused_only_for_its_keyed_identity() -> Result<()> {
    use std::io::{Read as _, Seek as _};

    let existing = tempfile::tempfile()?;
    let mut scratch = tempfile::tempfile()?;
    let name: &[u8] = if attributes::SYSTEM == 3 {
        b"note"
    } else {
        b"user.note"
    };
    let bytes = b"contents of an existing attribute";
    let naming = || -> Result<_> {
        let founder = crate::format1::tree::FounderRoot::from_words(
            crate::format1::words::Words::generate()?,
        )?;
        crate::engine::seal::SealKeys::new(&founder.backup_keys()?)
    };
    let (key, other) = (naming()?, naming()?);
    attributes::test_set_native(existing.as_fd(), name, bytes)?;
    let id = crate::utils::hash::ContentId::One(key.chunk(bytes));
    let size = bytes.len() as u64;
    assert!(read_existing_value(
        &existing,
        name,
        size,
        id,
        &key,
        &mut scratch,
        0
    )?);
    scratch.rewind()?;
    let mut read = Vec::new();
    scratch.read_to_end(&mut read)?;
    assert_eq!(read, bytes);
    assert!(!read_existing_value(
        &existing,
        name,
        size,
        id,
        &other,
        &mut scratch,
        0
    )?);
    Ok(())
}

#[cfg(test)]
#[test]
fn a_restore_value_gap_does_not_report_incomplete_source_capture() {
    let metadata = Metadata {
        denying: false,
        record: RestoreAttributes {
            state: 1,
            system: attributes::SYSTEM,
            ..RestoreAttributes::default()
        },
        indirect_unread: vec![(1, b"user.note".to_vec(), AttributeFailure::Missing)],
        ..Metadata::default()
    };
    assert!(!metadata.complete());
    assert_eq!(metadata.problems().0, INDIRECT_UNREAD);
}

async fn read_indirect(
    reader: &super::stream::ChunkReader<'_>,
    context: Option<&super::Context<'_>>,
    id: crate::utils::hash::ContentId,
    size: u64,
    file: &mut File,
    offset: u64,
) -> Result<Option<AttributeFailure>> {
    use super::{
        planned::{ReadFor, local_scratch_error, replacement},
        stream::ScratchWrite,
    };
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))
        .context("cannot seek attribute scratch")?;
    let mut failure = match reader.attribute(id, size, &mut *file).await {
        Ok(None) => return Ok(None),
        Ok(Some(failure)) => failure,
        Err(err) if err.is::<ScratchWrite>() || local_scratch_error(&err) => return Err(err),
        Err(_) => AttributeFailure::Missing,
    };
    let Some(context) = context else {
        return Ok(Some(failure));
    };
    let mut index = 0;
    loop {
        let Some(image) = replacement(context, index, ReadFor::Attribute).await? else {
            return Ok(Some(failure));
        };
        let replacement = super::stream::ChunkReader {
            catalog: &image.image.catalog,
            keys: &image.keys,
            bindings: Some(&image.bindings),
            ..*reader
        };
        file.seek(SeekFrom::Start(offset))
            .context("cannot seek attribute scratch")?;
        match replacement.attribute(id, size, &mut *file).await {
            Ok(None) => return Ok(None),
            Ok(Some(unread)) => failure = unread,
            Err(err) if err.is::<ScratchWrite>() || local_scratch_error(&err) => return Err(err),
            Err(err) => {
                tracing::debug!(error = %err, "cannot read the attribute from the refreshed catalog");
            }
        }
        index += 1;
    }
}

fn give_missing_access(
    file: &File,
    mode: u32,
    limited: u32,
    value: Acl<'_>,
    owner: (u32, u32),
) -> Result<bool> {
    let fd = file.as_fd();
    // Confirm the new ACL with no named grants before opening its mask.
    let closed = restore::access_with_mode(value.value, mode & 0o700);
    let narrowed = Acl {
        kind: value.kind,
        value: &closed,
    };
    if !restore::write_acl(fd, narrowed) {
        return Ok(false);
    }
    if restore::acl_matches(fd, Slot::Access, Some(narrowed))
        && set_mode(file, mode).is_ok()
        && restore::acl_matches(fd, Slot::Access, Some(value))
        && rustix::fs::fstat(file)
            .is_ok_and(|now| permissions_of(&now) == mode && (now.st_uid, now.st_gid) == owner)
    {
        return Ok(true);
    }
    set_mode(file, limited & 0o700)?;
    anyhow::ensure!(
        restore::clear_acl(fd, Slot::Access),
        "cannot remove the unconfirmed access ACL"
    );
    Ok(false)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn test_capability_value() -> [u8; 20] {
    // Format 2 with CAP_NET_BIND_SERVICE permitted and effective.
    [1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[test]
fn protected_attributes_require_root_and_exact_ownership_and_mode() -> Result<()> {
    let file = tempfile::tempfile()?;
    let stat = rustix::fs::fstat(&file)?;
    let exact = crate::utils::stat::Observed::of_stat(&stat).attributes;
    assert!(protected_eligible(true, &exact, &stat));
    assert!(!protected_eligible(false, &exact, &stat));
    for changed in [
        Attributes {
            mode: exact.mode ^ 0o040,
            ..exact
        },
        Attributes {
            uid: exact.uid.wrapping_add(1),
            ..exact
        },
        Attributes {
            gid: exact.gid.wrapping_add(1),
            ..exact
        },
    ] {
        assert!(!protected_eligible(true, &changed, &stat));
    }
    Ok(())
}

#[test]
fn protected_skips_are_reported_by_family_and_ignored_when_preserving_without_privilege()
-> Result<()> {
    let file = tempfile::tempfile()?;
    let wanted = crate::utils::stat::Observed::of_stat(&rustix::fs::fstat(&file)?).attributes;
    let mut unavailable = Problems::default();
    unavailable.protected_missing(b"trusted.one");
    unavailable.protected_missing(b"trusted.two");
    unavailable.protected_missing(b"system.example");
    let metadata = Metadata {
        protected_unavailable: unavailable,
        ..Metadata::default()
    };
    let mut problems = metadata.problems();
    let notices = Notices::default();
    notices.note(Path::new("/one"), problems);
    notices.note(Path::new("/two"), problems);
    assert_eq!(notices.warnings().len(), 2);
    assert!(!metadata.protected(&file, &wanted, false, true, &mut problems)?);
    assert_eq!(problems.0, 0);
    Ok(())
}

fn protected_eligible(root: bool, wanted: &Attributes, stat: &rustix::fs::Stat) -> bool {
    root && (stat.st_uid, stat.st_gid, permissions_of(stat))
        == (wanted.uid, wanted.gid, wanted.mode)
}

fn invalid_set_read(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::InvalidQuery | rusqlite::Error::InvalidColumnType(..))
    )
}

enum Access<'a> {
    Mode,
    Recorded(Acl<'a>),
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
    fn note(self, problems: &mut Problems, refusal: u32) {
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

fn whole_private_mode(wanted: &Attributes, stat: &rustix::fs::Stat) -> u32 {
    let mask = if (stat.st_uid, stat.st_gid) == (wanted.uid, wanted.gid) {
        0o7700
    } else {
        0o700
    };
    wanted.mode & mask
}

pub(super) use restore::read_whole_acl as whole_access;

pub(super) fn file_denies_delete(fd: BorrowedFd<'_>) -> bool {
    cfg!(target_os = "macos")
        && whole_access(fd).map_or(true, |acl| {
            acl.is_some_and(|(kind, value)| {
                Acl {
                    kind,
                    value: &value,
                }
                .denies_delete()
            })
        })
}

/// Check before reusing a private staging directory or a parked file.
pub(super) fn no_inherited(fd: BorrowedFd<'_>) -> bool {
    restore::acl_absent(fd, Slot::Default) && restore::acl_absent(fd, Slot::Access)
}

/// Closing the mask of an ACL to the last bit must not open what an entry of
/// it denied: Linux does not look at the ACL then, and takes everybody with an
/// entry for one of the others.
pub(super) fn closed_with_its_mask(fd: BorrowedFd<'_>, found: u32, mode: u32) -> u32 {
    if restore::SKIPS_CLOSED
        && found & 0o070 != 0
        && mode & 0o070 == 0
        && !restore::acl_absent(fd, Slot::Access)
    {
        mode & !0o007
    } else {
        mode
    }
}

pub(super) fn without_acl(file: &File) -> bool {
    restore::acl_absent(file.as_fd(), Slot::Access)
}

pub(super) fn clear_inherited(fd: BorrowedFd<'_>) -> bool {
    // The default first: a stop in between leaves the other one, which the
    // next restore into the directory closes.
    let default = restore::clear_acl(fd, Slot::Default);
    let whole = whole_access(fd).map_or(true, |acl| acl.is_some());
    if whole {
        let Ok(stat) = rustix::fs::fstat(fd) else {
            return false;
        };
        let mode = rustix::fs::Mode::from_raw_mode(stat.st_mode) & rustix::fs::Mode::RWXU;
        if rustix::fs::fchmod(fd, mode).is_err() {
            return false;
        }
        return default
            && restore::clear_acl(fd, Slot::Access)
            && rustix::fs::fstat(fd).is_ok_and(|stat| permissions_of(&stat) & !0o700 == 0);
    }
    default & restore::clear_acl(fd, Slot::Access)
}

#[cfg(test)]
#[test]
fn a_whole_list_needs_exact_bytes_and_ids_and_link_keys_keep_the_mode() -> Result<()> {
    use crate::utils::attributes::encoding::test_denying_snapshot;

    let source = test_denying_snapshot();
    let set = Set::supported(source.data.map(|bytes| (*bytes).clone()), None)?;
    let acl = set.acl(Slot::Access).context("saved ACL")?;
    let file = tempfile::tempfile()?;
    let stat = rustix::fs::fstat(&file)?;
    let mut wanted = crate::utils::stat::Observed::of_stat(&stat).attributes;
    wanted.mode = 0o7644;
    let metadata = Metadata::test_whole(acl, wanted.mode)?;
    assert!(metadata.recorded_whole(acl, &wanted, &stat));
    assert_eq!(whole_private_mode(&wanted, &stat), 0o7600);
    let mut different = acl.value.to_vec();
    *different.last_mut().context("ACL is empty")? ^= 1;
    assert!(!metadata.recorded_whole(
        Acl {
            value: &different,
            ..acl
        },
        &wanted,
        &stat
    ));
    let other = Attributes {
        gid: wanted.gid ^ 1,
        ..wanted
    };
    assert!(!metadata.recorded_whole(acl, &other, &stat));
    assert_eq!(whole_private_mode(&other, &stat), 0o600);

    let mut entry = RestoreEntry {
        path: PathBuf::from("file"),
        hash: crate::utils::hash::blake3_keyed_bytes(b"", &[0; 32]),
        size: 0,
        attributes: wanted,
        link_group: Some(1),
        torn: false,
        extended: metadata.record,
        state: 0,
    };
    let first = link_metadata(&entry, crate::utils::file_flags::System::NATIVE);
    entry.attributes.mode ^= 0o004;
    assert_ne!(
        first,
        link_metadata(&entry, crate::utils::file_flags::System::NATIVE)
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn an_existing_directory_is_closed_before_it_is_filled_when_an_acl_denied() -> Result<()> {
    use super::output::{Output, OutputOptions};

    let dir = tempfile::tempdir()?;
    let at = dir.path().join("d");
    for (denying, expected) in [(false, 0o755), (true, 0o700)] {
        std::fs::create_dir(&at)?;
        let file = File::open(&at)?;
        set_mode(&file, 0o755)?;
        let stat = rustix::fs::fstat(&file)?;
        let wanted = crate::utils::stat::Observed::of_stat(&stat).attributes;
        let output = Output::open(dir.path(), OutputOptions::default())?;
        let metadata = Metadata {
            denying,
            ..Metadata::default()
        };
        output.prepare_directory(&["d".into()], &wanted, None, Some(&metadata))?;
        assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), expected);
        // Above what is restored it is used as it is, or not at all.
        set_mode(&file, 0o755)?;
        let next = Some(std::ffi::OsStr::new("file"));
        let used = Output::open(dir.path(), OutputOptions::default())?.prepare_directory(
            &["d".into()],
            &wanted,
            next,
            Some(&metadata),
        );
        assert_eq!(used.is_err(), denying, "{used:?}");
        std::fs::remove_dir(&at)?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn the_plain_mode_keeps_out_whom_a_posix_acl_kept_out_on_every_system() -> Result<()> {
    // The owner and the group may read, one user nothing, everybody else may
    // read.
    let mut value = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1_u16, 6_u16, u32::MAX),
        (2, 0, 12_345),
        (4, 4, u32::MAX),
        (16, 4, u32::MAX),
        (32, 4, u32::MAX),
    ] {
        value.extend(tag.to_le_bytes());
        value.extend(perm.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    let linux = 1;
    let mut data = vec![1, linux, attributes::encoding::POSIX_ACCESS, 0];
    data.extend(u32::try_from(value.len())?.to_le_bytes());
    data.extend(&value);
    let dir = tempfile::tempdir()?;
    let stat = rustix::fs::fstat(File::open(dir.path())?)?;
    let mut wanted = crate::utils::stat::Observed::of_stat(&stat).attributes;
    wanted.mode = 0o644;
    let mut metadata = Metadata {
        set: Set::checked(data, linux, wanted.mode, true, false)?,
        ..Metadata::default()
    };
    metadata.record.access = u8::try_from(attributes::RECORDED)?;
    metadata.record.system = linux;
    let fallback = metadata.fallback_mode(&wanted, &stat);
    assert_eq!(fallback & 0o077, 0, "{fallback:o}");
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn settling_a_directory_does_not_open_its_own_acl_when_the_saved_one_denied() -> Result<()> {
    use super::output::{Output, OutputOptions};

    let dir = tempfile::tempdir()?;
    let at = dir.path().join("d");
    std::fs::create_dir(&at)?;
    let file = File::open(&at)?;
    // rwx for the owner, r-x for the mask and for a user who is not
    // the owner, whoever runs this, nothing for others.
    let mut local = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1_u16, 7_u16, u32::MAX),
        (2, 5, 12_345),
        (4, 5, u32::MAX),
        (16, 5, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        local.extend(tag.to_le_bytes());
        local.extend(perm.to_le_bytes());
        local.extend(id.to_le_bytes());
    }
    anyhow::ensure!(restore::write_acl(
        file.as_fd(),
        Acl {
            kind: attributes::encoding::POSIX_ACCESS,
            value: &local
        }
    ));
    let stat = rustix::fs::fstat(&file)?;
    let wanted = crate::utils::stat::Observed::of_stat(&stat).attributes;
    assert_eq!(permissions_of(&stat), 0o750);
    let mut metadata = Metadata {
        denying: true,
        ..Metadata::default()
    };
    metadata.record.state = u8::try_from(attributes::COMPLETE)?;
    metadata.record.access = u8::try_from(attributes::RECORDED)?;
    metadata.record.default = u8::try_from(attributes::ABSENT)?;
    metadata.record.system = attributes::SYSTEM;
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let names = ["d".into()];
    let (inode, _) = output.prepare_directory(&names, &wanted, None, Some(&metadata))?;
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);
    output.settle_directory_metadata(&names, inode, &wanted, false, &metadata, true)?;
    assert_eq!(permissions_of(&rustix::fs::fstat(&file)?), 0o700);

    // The ACL of another system says nothing that this one can be held to.
    // Not even when the mode is one that the ACL on record would allow.
    set_mode(&file, 0o710)?;
    let wanted = Attributes {
        mode: 0o710,
        ..wanted
    };
    metadata.denying = false;
    metadata.record.system = attributes::SYSTEM + 1;
    let mut other = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (1_u16, 7_u16, u32::MAX),
        (2, 1, 12_346),
        (4, 1, u32::MAX),
        (16, 1, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        other.extend(tag.to_le_bytes());
        other.extend(perm.to_le_bytes());
        other.extend(id.to_le_bytes());
    }
    let mut data = vec![1, attributes::SYSTEM, attributes::encoding::POSIX_ACCESS, 0];
    data.extend(u32::try_from(other.len())?.to_le_bytes());
    data.extend(&other);
    metadata.set = Set::checked(data, attributes::SYSTEM, 0o710, true, false)?;
    assert_eq!(metadata.fallback_mode(&wanted, &stat), 0o710);
    let next = Some(std::ffi::OsStr::new("file"));
    let used = output.prepare_directory(&names, &wanted, next, Some(&metadata));
    assert!(used.is_err(), "{used:?}");

    // One without an ACL is a mode like any: user 12345 has more here.
    metadata.set = Set::default();
    metadata.record.access = u8::try_from(attributes::ABSENT)?;
    let used = output.prepare_directory(&names, &wanted, next, Some(&metadata));
    assert!(used.is_err(), "{used:?}");
    Ok(())
}

#[cfg(test)]
#[test]
fn an_unsupported_whole_access_acl_gets_one_private_permissions_notice() -> Result<()> {
    use crate::utils::attributes::encoding::test_denying_snapshot;

    let source = test_denying_snapshot();
    let set = Set::supported(source.data.map(|bytes| (*bytes).clone()), None)?;
    let acl = set.acl(Slot::Access).context("saved ACL")?;
    let metadata = Metadata::test_whole(acl, 0o644)?;
    assert_eq!(metadata.unapplied(Problems(PRIVATE)).len(), 1);

    let problems = Problems(PRIVATE | ACCESS_UNSUPPORTED);
    assert_eq!(metadata.unapplied(problems), []);
    let notices = Notices::default();
    notices.note(Path::new("file"), problems);
    let warnings = notices.warnings();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings.join("").contains("safe plain permissions used"));
    Ok(())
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
    let data = wire(1, restore::ACCESS, &named_acl(6));
    let metadata = Metadata {
        record: RestoreAttributes {
            state: 1,
            access: 2,
            system: 1,
            ..RestoreAttributes::default()
        },
        set: Set::checked(data, 1, wanted.mode, true, false)?,
        ..Metadata::default()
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
