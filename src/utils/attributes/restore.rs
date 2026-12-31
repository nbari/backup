//! Attribute I/O on a held restore descriptor, with bounded reads.

use super::{SYSTEM, acl_items, encoding, platform, policy, posix, resource};
use anyhow::{Result, anyhow};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read},
    os::fd::BorrowedFd,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(all(test, target_os = "linux"))]
pub(crate) use super::posix::{ACCESS, DEFAULT};
use encoding::{MACOS_ACL, NFS4_ACL, POSIX_ACCESS, POSIX_DEFAULT, PROTECTED, XATTR};
use platform::posix_acl;
pub(crate) use platform::posix_acl::Slot;
/// Whether this system knows POSIX ACLs. Whether a volume does, it tells.
pub(crate) const POSIX: bool = SYSTEM != policy::MACOS;

/// An ACL in its stored form, with the type of its item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Acl<'a> {
    pub kind: u8,
    pub value: &'a [u8],
}

impl Acl<'_> {
    /// Where it belongs, whether or not this system can hold it.
    fn slot(self) -> Option<Slot> {
        match self.kind {
            POSIX_ACCESS | NFS4_ACL | MACOS_ACL => Some(Slot::Access),
            POSIX_DEFAULT => Some(Slot::Default),
            _ => None,
        }
    }

    pub(crate) const fn whole(self) -> bool {
        matches!(self.kind, NFS4_ACL | MACOS_ACL)
    }

    pub(crate) fn deny_only(self) -> bool {
        self.kind == MACOS_ACL && acl_items::macos_deny_only(self.value)
    }

    pub(crate) fn denies_delete(self) -> bool {
        self.kind == MACOS_ACL && acl_items::macos_denies(self.value, acl_items::MACOS_DELETE)
    }

    pub(crate) fn blocks_staging(self) -> bool {
        self.kind == MACOS_ACL
            && acl_items::macos_denies(self.value, acl_items::MACOS_CHANGE_CHILDREN)
    }
}

/// A checked wire set, retaining only its original bytes.
#[derive(Default)]
pub(crate) struct Set(Vec<u8>, Option<(File, Vec<Indirect>)>, InlineResults);

#[derive(Default)]
struct InlineResults {
    refused: Mutex<BTreeSet<Vec<u8>>>,
    #[cfg(test)]
    refuse_writes: bool,
}

pub(crate) struct Indirect {
    kind: u8,
    name: Vec<u8>,
    stored_name: Vec<u8>,
    offset: u64,
    size: u64,
    refused: AtomicBool,
    #[cfg(test)]
    test_fork: Option<std::sync::Arc<TestFork>>,
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_FORK: std::sync::Arc<TestFork>;
    pub(crate) static REFUSE_INLINE_WRITE: ();
}

/// Portable descriptor substitute for failure injection around positional
/// writes and read-back. The restore carries it into its blocking worker.
#[cfg(test)]
pub(crate) struct TestFork {
    pub(crate) expect_write_failure: bool,
    pub(crate) fail_cleanup: bool,
    pub(crate) short_write: bool,
    pub(crate) bytes: std::sync::Mutex<Vec<u8>>,
    pub(crate) written: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl TestFork {
    fn remove(&self) -> io::Result<()> {
        let mut bytes = self
            .bytes
            .lock()
            .map_err(|err| io::Error::other(err.to_string()))?;
        if self.fail_cleanup && !bytes.is_empty() {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        bytes.clear();
        Ok(())
    }

    fn write(&self, bytes: &[u8], offset: u64) -> io::Result<()> {
        if self.expect_write_failure && offset > 0 {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        self.bytes
            .lock()
            .map_err(|err| io::Error::other(err.to_string()))?
            .extend(bytes);
        self.written.fetch_add(bytes.len(), Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Plain<'a> {
    Inline(&'a [u8], &'a InlineResults),
    Indirect(&'a File, &'a Indirect),
}

enum WriteError {
    Refused(io::Error),
    Unremoved(anyhow::Error),
}

fn remove_value(remove: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    match remove() {
        Err(err) if platform::no_data(&err) => Ok(()),
        result => result,
    }
}

impl Plain<'_> {
    fn applied(self, fd: BorrowedFd<'_>, name: &[u8]) -> Result<bool> {
        let matches = match self.set(fd, name) {
            Ok(()) => self.matches_checked(fd, name)?,
            Err(WriteError::Refused(_)) => {
                self.note(name, false);
                return Ok(false);
            }
            Err(WriteError::Unremoved(err)) => return Err(err),
        };
        if !matches && (matches!(self, Self::Indirect(..)) || resource::native(name)) {
            let remove = || platform::remove(fd, name);
            #[cfg(test)]
            let remove = || {
                if let Self::Indirect(_, value) = self
                    && let Some(fork) = &value.test_fork
                {
                    return fork.remove();
                }
                remove()
            };
            remove_value(remove).map_err(|err| {
                anyhow!("cannot remove an attribute that failed read-back: {err}")
            })?;
        }
        self.note(name, matches);
        Ok(matches)
    }

    fn note(self, name: &[u8], given: bool) {
        match self {
            Self::Indirect(_, value) => value.refused.store(!given, Ordering::Relaxed),
            Self::Inline(_, refused) => {
                let mut refused = refused
                    .refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if given {
                    refused.remove(name);
                } else {
                    refused.insert(name.to_vec());
                }
            }
        }
    }

    fn set(self, fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), WriteError> {
        #[cfg(test)]
        if let Self::Inline(_, results) = self
            && results.refuse_writes
        {
            return Err(WriteError::Refused(io::Error::from_raw_os_error(
                libc::ENOSPC,
            )));
        }
        #[cfg(test)]
        if let Self::Indirect(file, value) = self
            && let Some(fork) = &value.test_fork
        {
            if fork.short_write {
                let bytes = value.bytes(file).map_err(scratch_read_failed)?;
                let prefix = bytes.split_at(bytes.len() / 2).0;
                fork.write(prefix, 0).map_err(WriteError::Refused)?;
                return finish_plain_write(Err(io::ErrorKind::WriteZero.into()), || fork.remove());
            }
            return replace_fork_with(
                &mut value.reader(file),
                value.size,
                || fork.remove(),
                |bytes, offset| fork.write(bytes, offset),
            );
        }
        match self {
            Self::Inline(mut bytes, _) if resource::native(name) => {
                let size = bytes.len() as u64;
                replace_fork(fd, name, &mut bytes, size)
            }
            Self::Inline(bytes, _) => {
                finish_plain_write(set_plain(fd, name, bytes), || platform::remove(fd, name))
            }
            Self::Indirect(file, value) if resource::native(name) => {
                replace_fork(fd, name, &mut value.reader(file), value.size)
            }
            Self::Indirect(file, value) => {
                let bytes = value.bytes(file).map_err(scratch_read_failed)?;
                finish_plain_write(set_plain(fd, name, &bytes), || platform::remove(fd, name))
            }
        }
    }

    fn matches(self, fd: BorrowedFd<'_>, name: &[u8]) -> bool {
        self.matches_checked(fd, name).unwrap_or(false)
    }

    fn matches_checked(self, fd: BorrowedFd<'_>, name: &[u8]) -> Result<bool> {
        #[cfg(test)]
        if let Self::Indirect(_, value) = self
            && value.test_fork.is_some()
        {
            return Ok(false);
        }
        Ok(match self {
            Self::Inline(bytes, _) => matches_value(fd, name, bytes),
            Self::Indirect(file, value) if resource::native(name) => {
                if platform::get(fd, name, &mut []).ok().map(|n| n as u64) != Some(value.size) {
                    return Ok(false);
                }
                resource::same(
                    resource::reader(fd, value.size),
                    value.reader(file),
                    value.size,
                )
                .map_err(|err| anyhow!("cannot read attribute scratch: {err}"))?
            }
            Self::Indirect(file, value) => match value.bytes(file) {
                Ok(bytes) => matches_value(fd, name, &bytes),
                Err(err) if err.kind() == io::ErrorKind::Unsupported => false,
                Err(err) => return Err(anyhow!("cannot read attribute scratch: {err}")),
            },
        })
    }
}

impl Plain<'_> {
    fn protected_bytes(self) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        match self {
            Self::Inline(bytes, _) => Ok(zeroize::Zeroizing::new(bytes.to_vec())),
            Self::Indirect(file, value) => value.bytes(file),
        }
    }
}

fn matches_protected(fd: BorrowedFd<'_>, name: &[u8], expected: &[u8]) -> bool {
    let mut bytes = zeroize::Zeroizing::new(vec![0; expected.len() + 1]);
    platform::get_protected(fd, name, &mut bytes).ok() == Some(expected.len())
        && bytes.get(..expected.len()) == Some(expected)
}

fn remove_protected(fd: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    remove_value(|| platform::remove_protected(fd, name))?;
    match platform::get_protected(fd, name, &mut []) {
        Err(err) if platform::no_data(&err) => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::other("the protected attribute is still present")),
    }
}

fn apply_protected(fd: BorrowedFd<'_>, name: &[u8], bytes: &[u8]) -> Result<bool> {
    match platform::set_protected(fd, name, bytes) {
        Ok(()) if matches_protected(fd, name, bytes) => return Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Unsupported
            ) =>
        {
            return Ok(false);
        }
        _ => (),
    }
    remove_protected(fd, name).map_err(|err| {
        anyhow!("cannot confirm removal of a protected attribute that failed read-back: {err}")
    })?;
    Ok(false)
}

fn scratch_read_failed(err: io::Error) -> WriteError {
    if err.kind() == io::ErrorKind::Unsupported {
        WriteError::Refused(err)
    } else {
        WriteError::Unremoved(anyhow!("cannot read attribute scratch: {err}"))
    }
}

fn finish_plain_write(
    result: io::Result<()>,
    remove: impl FnOnce() -> io::Result<()>,
) -> Result<(), WriteError> {
    match result {
        // FreeBSD's descriptor write can report a short byte count.
        Err(err) if err.kind() == io::ErrorKind::WriteZero => {
            Err(discard_failed_write(err, remove))
        }
        other => other.map_err(WriteError::Refused),
    }
}

fn discard_failed_write(write: io::Error, remove: impl FnOnce() -> io::Result<()>) -> WriteError {
    match remove_value(remove) {
        Ok(()) => WriteError::Refused(write),
        Err(cleanup) => WriteError::Unremoved(anyhow!(
            "cannot remove an attribute after a failed write ({write}): {cleanup}"
        )),
    }
}

impl Indirect {
    pub(crate) fn new(
        kind: u8,
        name: Vec<u8>,
        stored_name: Vec<u8>,
        offset: u64,
        size: u64,
    ) -> Self {
        Self {
            kind,
            name,
            stored_name,
            offset,
            size,
            refused: AtomicBool::new(false),
            #[cfg(test)]
            test_fork: TEST_FORK.try_with(std::sync::Arc::clone).ok(),
        }
    }

    fn reader<'a>(&self, file: &'a File) -> resource::At<'a> {
        resource::At {
            file,
            offset: self.offset,
            remaining: self.size,
        }
    }

    fn bytes(&self, file: &File) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let size = usize::try_from(self.size).map_err(|_| io::ErrorKind::InvalidData)?;
        if size > encoding::INDIRECT_BYTES {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut buf = zeroize::Zeroizing::new(vec![0; size]);
        self.reader(file).read_exact(&mut buf)?;
        Ok(buf)
    }
}

fn replace_fork(
    fd: BorrowedFd<'_>,
    name: &[u8],
    input: &mut impl Read,
    size: u64,
) -> Result<(), WriteError> {
    replace_fork_with(
        input,
        size,
        || platform::remove(fd, name),
        |bytes, offset| resource::write_at(fd, bytes, offset),
    )
}

fn replace_fork_with(
    input: &mut impl Read,
    size: u64,
    mut remove: impl FnMut() -> io::Result<()>,
    mut write: impl FnMut(&[u8], u64) -> io::Result<()>,
) -> Result<(), WriteError> {
    if size > u64::from(u32::MAX) + 1 {
        return Err(WriteError::Refused(io::ErrorKind::Unsupported.into()));
    }
    // A positional write can leave the previous fork's suffix in place.
    remove_value(&mut remove).map_err(WriteError::Refused)?;
    if size == 0 {
        write(&[], 0).map_err(|err| discard_failed_write(err, remove))
    } else {
        write_fork(input, size, write, remove)
    }
}

fn write_fork(
    input: &mut impl Read,
    size: u64,
    mut write: impl FnMut(&[u8], u64) -> io::Result<()>,
    mut remove: impl FnMut() -> io::Result<()>,
) -> Result<(), WriteError> {
    let mut buffer = zeroize::Zeroizing::new(vec![0; resource::BLOCK]);
    let mut offset = 0;
    while offset < size {
        let chunk = resource::prefix(&mut buffer, size - offset);
        if let Err(err) = input.read_exact(chunk) {
            let err = match remove_value(&mut remove) {
                Ok(()) => anyhow!("cannot read attribute scratch: {err}"),
                Err(cleanup) => anyhow!(
                    "cannot read attribute scratch ({err}) or remove its partial value: {cleanup}"
                ),
            };
            return Err(WriteError::Unremoved(err));
        }
        write(chunk, offset).map_err(|err| discard_failed_write(err, &mut remove))?;
        offset += chunk.len() as u64;
    }
    Ok(())
}

impl Set {
    pub(crate) fn refused_inline(&self) -> Vec<Vec<u8>> {
        self.2
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|name| {
                if SYSTEM == policy::FREEBSD {
                    [b"user.", name.as_slice()].concat()
                } else {
                    name.clone()
                }
            })
            .collect()
    }

    pub(crate) fn refused_indirect(&self) -> Vec<Vec<u8>> {
        self.1
            .iter()
            .flat_map(|(_, values)| values)
            .filter(|value| value.refused.load(Ordering::Relaxed))
            .map(|value| value.stored_name.clone())
            .collect()
    }

    #[cfg(test)]
    pub fn checked(
        bytes: Vec<u8>,
        system: u8,
        mode: u32,
        access: bool,
        default: bool,
    ) -> anyhow::Result<Self> {
        let (kind, acl_mode, default_found) = encoding::check(&bytes)?;
        anyhow::ensure!(
            system == kind
                && acl_mode.is_some() == access
                && acl_mode.is_none_or(|acl| acl == mode & 0o777)
                && default_found == default,
            "Attribute set disagrees with its entry"
        );
        Ok(Self(bytes, None, InlineResults::default()))
    }

    pub(crate) fn supported(
        bytes: Option<Vec<u8>>,
        indirect: Option<(File, Vec<Indirect>)>,
    ) -> anyhow::Result<Self> {
        if let Some(bytes) = &bytes {
            encoding::check(bytes)?;
        }
        Ok(Self(
            bytes.unwrap_or_default(),
            indirect,
            InlineResults {
                refused: Mutex::default(),
                #[cfg(test)]
                refuse_writes: REFUSE_INLINE_WRITE.try_with(|()| ()).is_ok(),
            },
        ))
    }

    #[cfg(test)]
    pub(crate) fn test_value(&self, key: &[u8]) -> Option<Vec<u8>> {
        if let Some((_, _, bytes)) =
            encoding::members(&self.0).find(|(kind, name, _)| *kind == XATTR && *name == key)
        {
            return Some(bytes.to_vec());
        }
        let (file, values) = self.1.as_ref()?;
        Some(
            values
                .iter()
                .find(|item| item.name == key)?
                .bytes(file)
                .ok()?
                .to_vec(),
        )
    }

    /// The ACL on record for this place.
    pub fn acl(&self, slot: Slot) -> Option<Acl<'_>> {
        encoding::members(&self.0)
            .map(|(kind, _, value)| Acl { kind, value })
            .find(|acl| acl.slot() == Some(slot))
    }

    fn plain(&self) -> impl Iterator<Item = (&[u8], Plain<'_>)> {
        encoding::members(&self.0)
            .filter_map(|(kind, name, value)| {
                (kind == XATTR
                    && self.0.get(1) == Some(&SYSTEM)
                    && policy::classify(SYSTEM, name) == policy::Name::Plain)
                    .then_some((name, Plain::Inline(value, &self.2)))
            })
            .chain(self.1.iter().flat_map(|(file, values)| {
                values
                    .iter()
                    .filter(|value| value.kind == XATTR)
                    .map(move |value| (value.name.as_slice(), Plain::Indirect(file, value)))
            }))
    }

    fn protected(&self) -> impl Iterator<Item = (&[u8], Plain<'_>)> {
        encoding::members(&self.0)
            .filter(|(kind, _, _)| *kind == PROTECTED)
            .map(|(_, name, value)| (name, Plain::Inline(value, &self.2)))
            .chain(self.1.iter().flat_map(|(file, values)| {
                values
                    .iter()
                    .filter(|value| value.kind == PROTECTED)
                    .map(move |value| (value.name.as_slice(), Plain::Indirect(file, value)))
            }))
    }

    pub(crate) fn has_protected(&self) -> bool {
        self.protected().next().is_some()
    }

    pub(crate) fn link_capability_matches(&self, fd: BorrowedFd<'_>) -> bool {
        let name = policy::CAPABILITY_NAME;
        if SYSTEM != policy::LINUX {
            return true;
        }
        match platform::get_protected(fd, name, &mut []) {
            // The destination may have been restored without capability support or privilege.
            Err(err) => platform::no_data(&err) || platform::unsupported(&err),
            Ok(size) => {
                self.0.get(1) == Some(&SYSTEM)
                    && self.protected().any(|(key, value)| {
                        key == name
                            && matches!(value, Plain::Inline(bytes, _) if bytes.len() == size
                                && matches_protected(fd, name, bytes))
                    })
            }
        }
    }

    /// Reports differences by name and returns whether a stored value was unreadable.
    pub(crate) fn inspect_protected(
        &self,
        fd: BorrowedFd<'_>,
        mut missing: impl FnMut(&[u8]),
    ) -> bool {
        let mut unread = false;
        for (name, value) in self.protected() {
            match value.protected_bytes() {
                Ok(bytes) if !matches_protected(fd, name, &bytes) => missing(name),
                Ok(_) => (),
                Err(_) => unread = true,
            }
        }
        unread
    }

    pub(crate) fn write_protected(
        &self,
        fd: BorrowedFd<'_>,
        eligible: bool,
        regular: bool,
        preserve: bool,
        mut missing: impl FnMut(&[u8]),
    ) -> Result<bool> {
        let native = self.0.get(1).is_none_or(|system| *system == SYSTEM);
        let mut added = false;
        for (name, value) in self.protected() {
            if !native || !eligible || (name == policy::CAPABILITY_NAME && !regular) {
                missing(name);
                continue;
            }
            let bytes = value.protected_bytes()?;
            if preserve {
                match platform::get_protected(fd, name, &mut []) {
                    Ok(_) if matches_protected(fd, name, &bytes) => continue,
                    Err(err) if platform::no_data(&err) => (),
                    _ => {
                        missing(name);
                        continue;
                    }
                }
            }
            if apply_protected(fd, name, &bytes)? {
                added = true;
            } else {
                missing(name);
            }
        }
        Ok(added)
    }

    /// The staging inode is still private when an access fallback is needed.
    pub(crate) fn clear_protected(
        &self,
        fd: BorrowedFd<'_>,
        mut missing: impl FnMut(&[u8]),
    ) -> Result<()> {
        for (name, _) in self.protected() {
            match platform::get_protected(fd, name, &mut []) {
                Ok(_) => remove_protected(fd, name)?,
                Err(err) if platform::no_data(&err) || platform::unsupported(&err) => (),
                Err(err) => return Err(err.into()),
            }
            missing(name);
        }
        Ok(())
    }

    pub fn omitted(&self) -> bool {
        encoding::members(&self.0).any(|(kind, name, _)| {
            kind != PROTECTED
                && (self.0.get(1) != Some(&SYSTEM)
                    || match kind {
                        XATTR => policy::classify(SYSTEM, name) != policy::Name::Plain,
                        POSIX_ACCESS | POSIX_DEFAULT => !POSIX,
                        NFS4_ACL | MACOS_ACL => false,
                        _ => true,
                    })
        })
    }

    pub fn write_plain(&self, fd: BorrowedFd<'_>, remove_extra: bool) -> Result<bool> {
        let mut ok = true;
        for (name, expected) in self.plain() {
            ok &= expected.applied(fd, name)?;
        }
        if remove_extra {
            ok &= self.extras(fd, |name| platform::remove(fd, name).is_ok());
        }
        Ok(ok)
    }

    /// Fill absent names without changing a value or removing an extra name.
    pub fn fill_plain(&self, fd: BorrowedFd<'_>) -> Result<(bool, bool, bool)> {
        let (mut added, mut different, mut refused) = (false, false, false);
        for (name, value) in self.plain() {
            match platform::get(fd, name, &mut []) {
                Err(err) if platform::no_data(&err) => {
                    let given = value.applied(fd, name)?;
                    added |= given;
                    refused |= !given;
                }
                Ok(_) => {
                    let same = value.matches_checked(fd, name)?;
                    value.note(name, true);
                    different |= !same;
                }
                Err(_) => {
                    value.note(name, false);
                    refused = true;
                }
            }
        }
        different |= !self.extras(fd, |_| false);
        Ok((added, different, refused))
    }

    pub fn plain_matches(
        &self,
        fd: BorrowedFd<'_>,
        complete: bool,
        probe: Option<BorrowedFd<'_>>,
    ) -> (bool, bool) {
        let (mut matches, mut refused) = (true, false);
        for (name, value) in self.plain() {
            let same = value.matches(fd, name);
            let replay = probe.map(|stage| value.set(stage, name));
            if matches!(replay, Some(Err(WriteError::Unremoved(_)))) {
                return (false, false);
            }
            let omitted = if same {
                false
            } else {
                let read = platform::get(fd, name, &mut []);
                let unsupported = read
                    .as_ref()
                    .is_err_and(|err| err.kind() == io::ErrorKind::Unsupported);
                let write_refused = matches!(replay, Some(Err(WriteError::Refused(err)))
                    if space_error(&err) || matches!(err.kind(), io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied));
                unsupported || (write_refused && read.is_err_and(|err| platform::no_data(&err)))
            };
            if same || omitted {
                value.note(name, same);
            }
            refused |= omitted;
            matches &= same || omitted;
        }
        (
            matches && (!complete || self.extras(fd, |_| false)),
            refused,
        )
    }

    pub fn write_priority_acl(&self, fd: BorrowedFd<'_>, acl: Acl<'_>) -> Result<(bool, bool)> {
        match set_acl(fd, acl) {
            Ok(()) => Ok((true, true)),
            Err(err) if space_error(&err) => {
                let mut removed = true;
                for (name, value) in self.plain() {
                    removed &= match platform::remove(fd, name) {
                        Ok(()) => true,
                        Err(err) => platform::no_data(&err),
                    };
                    value.note(name, false);
                }
                let given = set_acl(fd, acl).is_ok();
                let plain = (!given || acl.slot() != Some(Slot::Access) || open_acl_to_owner(fd))
                    && self.write_plain(fd, false)?;
                Ok((given, plain && removed))
            }
            Err(_) => Ok((false, true)),
        }
    }
    fn extras(&self, fd: BorrowedFd<'_>, mut extra: impl FnMut(&[u8]) -> bool) -> bool {
        match platform::with_names(fd, |names| {
            let mut ok = true;
            for name in names {
                if policy::classify(SYSTEM, name) == policy::Name::Plain
                    && !self.plain().any(|(kept, _)| kept == name)
                {
                    ok &= extra(name);
                }
            }
            ok
        }) {
            Ok(result) => result,
            Err(err) => platform::unsupported(&err),
        }
    }
}

/// A just-written access ACL can make the staged file read-only before the
/// plain values are put back. The caller sets and checks the final mode.
pub(crate) fn open_acl_to_owner(fd: BorrowedFd<'_>) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|stat| {
        let mode = rustix::fs::Mode::from_raw_mode(stat.st_mode);
        mode.contains(rustix::fs::Mode::WUSR)
            || rustix::fs::fchmod(fd, mode | rustix::fs::Mode::WUSR).is_ok()
    })
}

fn matches_value(fd: BorrowedFd<'_>, name: &[u8], expected: &[u8]) -> bool {
    // One extra byte distinguishes a longer value on a volume that truncates reads.
    let mut actual = vec![0; expected.len() + 1];
    matches!(platform::get(fd, name, &mut actual), Ok(n) if actual.get(..n) == Some(expected))
}

/// Read the kind and stored value together. Unsupported and absent are
/// distinct from a list the system could not read or the format cannot hold.
pub(crate) fn read_acl(fd: BorrowedFd<'_>, slot: Slot) -> io::Result<Option<(u8, Vec<u8>)>> {
    if slot == Slot::Default {
        return posix_acl::read(fd, slot).map(|value| value.map(|value| (POSIX_DEFAULT, value)));
    }
    read_access(fd, true)
}

/// Look for a whole list without interpreting uncertain POSIX reads as one.
pub(crate) fn read_whole_acl(fd: BorrowedFd<'_>) -> io::Result<Option<(u8, Vec<u8>)>> {
    match read_access(fd, false) {
        Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(None),
        result => result,
    }
}

/// Whether the restorer may add and remove entries in this directory: its
/// system says so.
pub(crate) fn may_change_children(fd: BorrowedFd<'_>) -> bool {
    #[cfg(target_os = "macos")]
    return platform::may_change_children(fd);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        true
    }
}

#[cfg(target_os = "linux")]
fn read_access(fd: BorrowedFd<'_>, include_posix: bool) -> io::Result<Option<(u8, Vec<u8>)>> {
    match posix_acl::read(fd, Slot::Access) {
        Err(err) if platform::unsupported(&err) => read_linux_nfs4(fd),
        result if include_posix => result.map(|value| value.map(|value| (POSIX_ACCESS, value))),
        _ => Ok(None),
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn read_access(fd: BorrowedFd<'_>, include_posix: bool) -> io::Result<Option<(u8, Vec<u8>)>> {
    platform::access_acl(fd, include_posix)?
        .map(|(kind, value)| {
            value
                .map(|value| (kind, value))
                .ok_or_else(|| io::ErrorKind::InvalidData.into())
        })
        .transpose()
}

#[cfg(target_os = "linux")]
fn read_linux_nfs4(fd: BorrowedFd<'_>) -> io::Result<Option<(u8, Vec<u8>)>> {
    use super::nfs4;
    let size = match platform::get(fd, nfs4::NAME, &mut []) {
        Err(err) if platform::no_data(&err) => return Ok(None),
        result => result?,
    };
    if size == 0 || size > encoding::INLINE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = vec![0; size];
    let len = platform::get(fd, nfs4::NAME, &mut value)?;
    value.truncate(len);
    let stat = rustix::fs::fstat(fd)?;
    let directory = rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir();
    if nfs4::mode_only(&value, stat.st_mode, directory) {
        Ok(None)
    } else {
        Ok(Some((NFS4_ACL, value)))
    }
}

pub(crate) fn acl_absent(fd: BorrowedFd<'_>, slot: Slot) -> bool {
    match read_acl(fd, slot) {
        Ok(found) => found.is_none(),
        Err(err) => err.kind() == io::ErrorKind::Unsupported,
    }
}

pub(crate) fn acl_unsupported(fd: BorrowedFd<'_>, expected: Acl<'_>) -> bool {
    if !expected.whole() {
        return posix_acl::read(fd, Slot::Access)
            .is_err_and(|err| err.kind() == io::ErrorKind::Unsupported);
    }
    #[cfg(target_os = "macos")]
    if expected.kind == MACOS_ACL {
        use std::os::fd::AsRawFd as _;

        // _PC_EXTENDED_SECURITY_NP is 13 in the macOS SDK's sys/unistd.h.
        // SAFETY: the borrowed descriptor stays live through the call.
        let supported = unsafe { libc::fpathconf(fd.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP) };
        if supported >= 0 {
            return supported == 0;
        }
    }
    #[cfg(target_os = "freebsd")]
    if expected.kind == NFS4_ACL {
        return platform::supports_nfs4(fd).is_ok_and(|supported| !supported);
    }
    #[cfg(target_os = "linux")]
    if expected.kind == NFS4_ACL && posix_acl::read(fd, Slot::Access).is_ok() {
        return true;
    }
    read_acl(fd, Slot::Access).is_err_and(|err| err.kind() == io::ErrorKind::Unsupported)
}

pub(crate) fn acl_present(fd: BorrowedFd<'_>, slot: Slot) -> bool {
    matches!(read_acl(fd, slot), Ok(Some(_)))
}

pub(crate) fn clear_acl(fd: BorrowedFd<'_>, slot: Slot) -> bool {
    match read_acl(fd, slot) {
        Ok(None) => return true,
        Err(err) if err.kind() == io::ErrorKind::Unsupported => return true,
        Ok(Some((kind, _))) if kind == POSIX_ACCESS || kind == POSIX_DEFAULT => {
            let _ = posix_acl::remove(fd, slot);
        }
        _ if slot == Slot::Default => {
            let _ = posix_acl::remove(fd, slot);
        }
        _ => clear_native_access(fd),
    }
    acl_absent(fd, slot)
}

#[cfg(target_os = "macos")]
fn clear_native_access(fd: BorrowedFd<'_>) {
    let _ = platform::take_macos(fd);
}

#[cfg(target_os = "freebsd")]
fn clear_native_access(fd: BorrowedFd<'_>) {
    let _ = platform::take_nfs4(fd);
}

#[cfg(target_os = "linux")]
fn clear_native_access(fd: BorrowedFd<'_>) {
    use super::nfs4;

    // Preserve the POSIX removal path on a volume where the read failed.
    if !posix_acl::read(fd, Slot::Access).is_err_and(|err| platform::unsupported(&err)) {
        let _ = posix_acl::remove(fd, Slot::Access);
        return;
    }
    let _ = platform::remove(fd, nfs4::NAME);
    if !acl_absent(fd, Slot::Access)
        && let Ok(stat) = rustix::fs::fstat(fd)
    {
        let directory = rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir();
        if let Some(value) = nfs4::of_mode(stat.st_mode, directory) {
            let _ = platform::set(fd, nfs4::NAME, &value);
        }
    }
}

pub(crate) fn acl_matches(fd: BorrowedFd<'_>, slot: Slot, expected: Option<Acl<'_>>) -> bool {
    let Some(expected) = expected else {
        return acl_absent(fd, slot);
    };
    expected.slot() == Some(slot) && compare_acl(fd, slot, expected, |a, b| a == b)
}

/// A whole list must match byte for byte. A POSIX list may have had its
/// owner entry or mask narrowed by a stopped restore.
pub(crate) fn same_access(fd: BorrowedFd<'_>, expected: Acl<'_>) -> bool {
    if expected.whole() {
        return acl_matches(fd, Slot::Access, Some(expected));
    }
    expected.slot() == Some(Slot::Access)
        && compare_acl(fd, Slot::Access, expected, posix::same_access)
}

/// The group and other bits of a plain mode that lets in nobody whom this ACL
/// kept out.
pub(crate) fn plain_fallback(acl: Acl<'_>) -> Option<u32> {
    (acl.kind == POSIX_ACCESS)
        .then(|| posix::plain_fallback(acl.value))
        .flatten()
}

pub(crate) use posix::SKIPS_CLOSED;

pub(crate) fn access_with_mode(acl: &[u8], mode: u32) -> Vec<u8> {
    posix::with_mode(acl, mode)
}

fn compare_acl(
    fd: BorrowedFd<'_>,
    slot: Slot,
    expected: Acl<'_>,
    compare: impl FnOnce(&[u8], &[u8]) -> bool,
) -> bool {
    let Ok(Some((kind, mut actual))) = read_acl(fd, slot) else {
        return false;
    };
    if kind != expected.kind {
        return false;
    }
    if !expected.whole() {
        posix::sort_named(&mut actual);
    }
    compare(&actual, expected.value)
}

/// Whether the ACL of the entry, with the mode it has or `at` another one,
/// gives somebody more than what is on record. One that cannot be read may.
pub(crate) fn acl_grants_more(
    fd: BorrowedFd<'_>,
    at: Option<u32>,
    ids: (u32, u32),
    recorded: Option<Acl<'_>>,
    mode: u32,
    recorded_ids: (u32, u32),
) -> bool {
    if recorded.is_some_and(Acl::whole) {
        return false;
    }
    let mut raw = match posix_acl::read(fd, Slot::Access) {
        Ok(Some(raw)) => raw,
        Ok(None) => return false,
        Err(err) => return err.kind() != io::ErrorKind::Unsupported,
    };
    posix::sort_named(&mut raw);
    if let Some(mode) = at {
        raw = posix::with_mode(&raw, mode);
    }
    posix::grants_more(&raw, ids, recorded.map(|acl| acl.value), mode, recorded_ids)
}

pub(crate) fn write_acl(fd: BorrowedFd<'_>, acl: Acl<'_>) -> bool {
    set_acl(fd, acl).is_ok()
}

fn set_acl(fd: BorrowedFd<'_>, acl: Acl<'_>) -> io::Result<()> {
    #[cfg(test)]
    if REFUSE_ACL_WRITE.get() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    #[cfg(test)]
    if SPACE_FOR_ACL.get() && platform::get(fd, b"user.crowds-acl", &mut []).is_ok() {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    match acl.kind {
        POSIX_ACCESS => posix_acl::set(fd, Slot::Access, acl.value),
        POSIX_DEFAULT => posix_acl::set(fd, Slot::Default, acl.value),
        #[cfg(target_os = "macos")]
        MACOS_ACL => platform::give_macos(fd, acl.value),
        #[cfg(target_os = "freebsd")]
        NFS4_ACL => platform::give_nfs4(fd, acl.value),
        #[cfg(target_os = "linux")]
        NFS4_ACL
            if posix_acl::read(fd, Slot::Access).is_err_and(|err| platform::unsupported(&err)) =>
        {
            platform::set(fd, super::nfs4::NAME, acl.value)
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

fn set_plain(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(&errno) = REFUSE_PLAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(name)
    {
        return Err(io::Error::from_raw_os_error(errno));
    }
    #[cfg(test)]
    if SPACE_FOR_ACL.get() && name == b"user.crowds-acl" && acl_present(fd, Slot::Access) {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    platform::set(fd, name, value)
}

fn space_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSPC | libc::EDQUOT | libc::E2BIG)
    )
}

#[cfg(test)]
thread_local! {
    pub(crate) static REFUSE_ACL_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static SPACE_FOR_ACL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
static REFUSE_PLAIN: std::sync::Mutex<std::collections::BTreeMap<&'static [u8], i32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(all(test, target_os = "linux"))]
pub(crate) struct PlainRefusal(&'static [u8]);

#[cfg(all(test, target_os = "linux"))]
impl PlainRefusal {
    pub(crate) fn at(name: &'static [u8], errno: i32) -> Self {
        REFUSE_PLAIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name, errno);
        Self(name)
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for PlainRefusal {
    fn drop(&mut self) {
        REFUSE_PLAIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(self.0);
    }
}
