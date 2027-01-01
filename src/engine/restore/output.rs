//! Where a restore writes: the directory it was given, and nothing outside it.
//!
//! Every step is relative to a directory that is held open, from the root
//! down, and no step follows a link below the root. So a file is written where
//! its path under the root says: a directory that is a link, or that is swapped
//! for one, is refused, not followed. The root itself may be a link; it names
//! what it leads to.
//!
//! A file's content goes to a temporary file in the directory of the file
//! ([`Output::stage`]), a part at a time, and the file is put in place only
//! when whoever filled it says that it is the content ([`Staged::publish`]):
//! it is synced, and put in place in one step that either leaves nothing or
//! the whole file. Without `overwrite` that step fails when the name is
//! taken, so nothing that exists is replaced, also not something that
//! appeared a moment ago: a rename that does not replace (Linux, macOS),
//! which takes the temporary name away in the same step, or, where the
//! system or the filesystem has none, a hard link, after which the
//! temporary name is removed. With `overwrite`, the step is a rename, which
//! replaces a file or a link, and nothing else. A temporary file that is not
//! published is removed.
//!
//! A temporary file has a name with 128 random bits in it, made up after the
//! files to restore are known, so that none of them has it, however the
//! filesystem compares names. And should one have it all the same, it is told:
//! the temporary files that exist are known by what they are (device and file
//! number), and a file whose name leads to one of them fails. It is never
//! taken for a file that exists, and never replaced. (A filesystem that gives
//! each file a second, short name, as FAT does, derives it from the start of
//! the name, which is not random. A file of the backup with that very name
//! fails in the same way.)
//!
//! The directories of the backup itself, and the links that lead to them, are
//! known in the same way, not by how they are spelled: a file is refused when
//! a directory on its way is one of them, or when its name is one of them.
//!
//! Nothing that is there is changed, but a selected directory that is the
//! restorer's own: it is used, and settled as one that was made. A file, a
//! link or a pipe that is there is in place only when it already is what
//! this restore would have made there, its attributes included, and is then
//! left as it is ([`Output::examine`], [`Output::keep`],
//! [`Output::make_special`]); anything else is left alone and told. A
//! restore gives what it makes its attributes before it puts it in place,
//! so what a restore that was stopped put in place is in place.
//!
//! What this cannot do is hold the tree still. Someone else who may write
//! below the root can move a directory that is held open here, or put another
//! file under a temporary name. Publication checks the identity on both
//! sides of the move. It removes a substituted entry only in the private stage.

use super::{
    durability::Directories,
    flags::{self, Flags},
    metadata::{self, Metadata, Problems},
    plan::Plan,
};
use crate::utils::{
    attributes::{encoding::NFS4_ACL, restore::Acl},
    durability,
    format::escaped_path,
    stat::{Attributes, Special},
};
use anyhow::{Context, Result, anyhow, ensure};
use rand::Rng;
use rustix::{
    fd::OwnedFd,
    fs::{
        AtFlags, FileType, Mode, OFlags, fstat, linkat, lstat, mkdirat, open, openat, renameat,
        statat, symlinkat, unlinkat,
    },
    io::Errno,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::{
        fd::{AsFd, BorrowedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use unicode_normalization::UnicodeNormalization;

/// What a new file is asked to be until it is whole and takes its own mode:
/// read and written by its owner (0600), since a backup can hold secrets.
/// (The umask can take more away.)
const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);

/// What a new directory is asked to be: its owner's (0700).
const DIRECTORY_MODE: Mode = Mode::RWXU;

/// How the name of every temporary file begins.
const TEMPORARY_PREFIX: &str = ".backup-restore.";

/// What a test runs at a point of a restore, once.
#[cfg(test)]
type Hook = std::cell::Cell<Option<Box<dyn FnOnce()>>>;

#[cfg(test)]
thread_local! {
    static AFTER_MOVE: Hook = std::cell::Cell::new(None);
    /// Between the look at what has the place of a file and its opening.
    static BEFORE_OPEN: Hook = std::cell::Cell::new(None);
    /// Between the read of a link that is there and the look that ties
    /// what was read to it.
    static AFTER_READ_LINK: Hook = std::cell::Cell::new(None);
    static BEFORE_LINK_METADATA: Hook = std::cell::Cell::new(None);
    // A chown to the same UID still clears capabilities, also with a single-ID map.
    #[cfg(target_os = "linux")]
    static FORCE_STAGE_CHOWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run the test hook `hook` holds, once.
#[cfg(test)]
fn run_hook(hook: &'static std::thread::LocalKey<Hook>) {
    hook.with(|hook| {
        if let Some(action) = hook.take() {
            action();
        }
    });
}

/// How many names are tried for a temporary file before giving up.
const TEMPORARY_NAMES_TRIED: usize = 16;

/// How far up a directory is looked at to tell that it is not inside a
/// directory of the backup: deeper than a tree gets.
const LEVELS_ABOVE: usize = 1 << 20;

/// How many levels up are named in one path (`../../..`), which has to stay
/// shorter than the system takes; then a directory is opened to go on from.
const LEVELS_AT_ONCE: usize = 256;

/// What became of a file that was to be written.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Written {
    /// The file is in place, with this many bytes.
    Restored(u64),
    /// Something has the name of the file, and was left alone.
    Exists,
}

/// A file this restore put in place, to give another name: the directory
/// it is in, its name there, and what it is, held open so that no other
/// file can be given its number while it is used.
pub(super) struct Origin {
    directory: OwnedFd,
    name: OsString,
    inode: Inode,
    held: File,
}

/// What became of a link or a pipe that was to be made.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Made {
    /// It was made.
    Restored,
    /// It was there, as this restore would have made it (its attributes
    /// included), and is left as it is.
    InPlace,
    /// Something else has its name, and was left alone.
    Exists,
}

/// What has the place of a file, as [`Output::examine`] found it.
pub(super) enum Examined {
    /// Nothing: the file is to be written there.
    Missing,
    /// A regular file of the length on record, open to be looked at.
    File(Box<Existing>),
    /// Something else, which is left alone.
    Other,
}

/// A file that has the place of a file of the restore, open to be read, and
/// what its descriptor told of it when it was opened. Nothing of it is
/// changed.
pub(super) struct Existing {
    /// The directory it is in, and its name there.
    directory: OwnedFd,
    name: OsString,
    inode: Inode,
    file: File,
    stat: rustix::fs::Stat,
}

/// What became of another name of a file that is in place.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Linked {
    /// The name is the file's now.
    Restored,
    /// Something has the name, and was left alone.
    Exists,
    /// No link was made, for this reason: the file is to be written apart.
    Apart(String),
}

/// A file by the device it is on and its number there. (The two are numbers of
/// different widths on different systems; this holds any of them.)
pub(super) type Inode = (i128, i128);

/// How a restore writes.
#[derive(Default)]
pub(super) struct OutputOptions {
    /// Replace a file or a link that has the name of a restored file.
    pub(super) overwrite: bool,
    /// Write onto a volume that gives what is made more access than asked
    /// (see [`WIDER`]).
    pub(super) wider_modes: bool,
    /// What nothing is written into, and what is not replaced: the directories
    /// of the backup, and the links that lead to them. Each path is the entry
    /// it names; a link is not followed.
    pub(super) kept_out: Vec<PathBuf>,
    pub(super) held: Vec<Inode>,
    /// Names that are kept free in the directory they are in, whether or not
    /// something has them now, under any spelling that differs only in case:
    /// what SQLite makes next to the catalog when it needs it. A volume that
    /// takes `A` and `a` for one name would give a restored file the name.
    /// Each path's directory exists (the catalog is in it), and is known by
    /// what it is.
    pub(super) kept_free: Vec<PathBuf>,
}

/// The directory a restore writes into.
pub(super) struct Output {
    pub(super) flags: Flags,
    root: OwnedFd,
    root_path: PathBuf,
    /// The direct parent and any others that gained a directory on the way in.
    root_parents: Vec<(PathBuf, OwnedFd)>,
    directories: Directories,
    overwrite: bool,
    wider_modes: bool,
    /// The directories of the backup and the links to them that exist, by
    /// what they are.
    kept_out: HashSet<Inode>,
    /// The names kept free, by the directory they are in (see
    /// [`OutputOptions::kept_free`]).
    kept_free: Vec<(Inode, OsString)>,
    /// In the name of every temporary file: what no name of the restore has.
    nonce: u128,
    /// Makes the names of the temporary files differ.
    sequence: AtomicU64,
    /// Whether the directory restored into was made by this restore.
    root_made: bool,
    files: Mutex<Files>,
    plan: Mutex<Weak<Plan>>,
    /// The owner each volume gives what this restore makes on it, by device,
    /// where it is not the restorer (NFS that squashes owners, a volume
    /// mounted with an owner of its own): learnt when first needed.
    volume_owners: Mutex<HashMap<i128, u32>>,
    /// The directory each file is made, filled and given its attributes in
    /// before it is put in place, by the directory it is put in, with the
    /// count of the files that are in it: one for each, made when first
    /// needed, that nobody but the restorer may open, and removed when the
    /// last file in it is done ([`Output::staging_in`]). So a restore holds
    /// open, and leaves if it is killed, no more of them than files on the
    /// way.
    stagings: Mutex<HashMap<Inode, (Arc<Staging>, usize)>>,
    /// The stagings that could not be removed when their last file was
    /// closed: the path of the directory they are in below the root, and why.
    left_behind: Mutex<Vec<(PathBuf, String)>>,
    /// Where a test stops this restore as a kill would (see
    /// [`Output::killed`]).
    #[cfg(test)]
    stop: Option<Arc<super::stop::Stop>>,
    /// Set by a test: the rename that does not replace answers that the
    /// filesystem does not know it, so the hard link is used instead.
    #[cfg(test)]
    rename_refused: std::sync::atomic::AtomicBool,
}

/// A temporary file of the restore, open. Its staging is left only once it
/// is closed, the last handle to it dropped: a volume that keeps a file
/// that is open and unlinked under another name in its directory (NFS)
/// empties the staging only then.
pub(super) struct OpenFile {
    // Closed before the staging is left: fields are dropped in order.
    file: File,
    staging_use: StagingUse,
}

impl std::ops::Deref for OpenFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

/// One file's use of a staging, left when it is dropped (see
/// [`Output::leave_staging`]).
struct StagingUse {
    output: Arc<Output>,
    staging: Arc<Staging>,
    remove: std::sync::atomic::AtomicBool,
}

impl Drop for StagingUse {
    fn drop(&mut self) {
        // Stopped by a test as a kill would: the staging stays.
        #[cfg(test)]
        if self.output.killed() {
            return;
        }
        if self.remove.load(Ordering::Relaxed)
            && let Err(err) = self.output.leave_staging(&self.staging)
        {
            self.output
                .left_behind
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((self.staging.so_far.clone(), format!("{err:#}")));
        }
    }
}

/// A directory of the restore in a directory files are put in (see
/// [`Output::staging_in`]).
struct Staging {
    shared: bool,
    /// The directory it is in, and what that is.
    parent: OwnedFd,
    at: Inode,
    /// The path of that directory below the root, for what is said of it.
    so_far: PathBuf,
    private: Private,
}

/// The files of a restore, by what they are. Looked at and changed under one
/// lock, together with the step that makes a temporary file or puts a file in
/// place: so a name is compared with every file that is there by then.
#[derive(Default)]
struct Files {
    /// The files that are in place. A name that leads to one of them is
    /// another spelling of it on this filesystem (which may take `A` and `a`
    /// for one name), not a file to replace.
    published: HashSet<Inode>,
    /// The temporary files that exist.
    staged: HashSet<Inode>,
    /// The directories this restore made: they take the attributes on
    /// record, where one that was there already keeps its own (unless
    /// `overwrite`, or it is in `taken`).
    made: HashSet<Inode>,
    /// The selected directories that were there and are the restorer's own
    /// ([`is_own`]), or any with `overwrite`: used, and settled as made ones
    /// are. Each with whether it had the attributes a restore gives it when
    /// it was found, before this restore opened it or wrote in it.
    taken: HashMap<Inode, TakenDirectory>,
    /// The files that were there and were found to be the files on record
    /// ([`Output::keep`]): one that is given another name is in
    /// `published` as well, and its names that were there already are its
    /// own, not another file of this restore.
    found: HashSet<Inode>,
}

#[derive(Clone, Copy)]
struct TakenDirectory {
    mode: u32,
    /// It had the access ACL on record, before it was closed.
    had_access: bool,
    had_owner_and_time: bool,
    compared_before_close: Option<Problems>,
}

#[derive(Clone, Copy)]
enum DirectoryWrite {
    New,
    Replace,
    /// What it was when it was found.
    Fill(TakenDirectory),
}

/// What an entry was given of the attributes on record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Given {
    /// All of them.
    Whole,
    /// Not all of them, and nobody gains access: an owner or a group, or a
    /// set-id or sticky bit, that the system did not let the restorer give
    /// (its mode is then narrowed for the owner and group it has,
    /// [`mode_for`]), or a mode the volume does not keep that gives others
    /// no more.
    Less(Taken),
    /// More access than on record: the volume did not keep the mode it was
    /// given (one without modes, such as FAT). Without `wider_modes` such an
    /// entry is not restored.
    Wider(Taken),
}

/// The mode and the owner an entry has, as it tells them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Taken {
    /// Its permission bits, with set-id and sticky.
    pub(super) mode: u32,
    /// Its owner and group.
    pub(super) owner: (u32, u32),
}

/// What an entry that `stat` tells of was given, when it was to have `mode`
/// and the owner and group `wanted`. A directory that others may write in,
/// without the sticky bit it was to have, gives them more (they may remove
/// what is in it), and so does a set-id bit a file was not to have.
fn given(stat: &rustix::fs::Stat, mode: u32, wanted: (u32, u32)) -> Given {
    let taken = Taken {
        mode: permissions_of(stat),
        owner: (stat.st_uid, stat.st_gid),
    };
    let directory = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
    let lost_sticky =
        directory && mode & 0o1000 != 0 && taken.mode & 0o1000 == 0 && taken.mode & 0o022 != 0;
    // A set-id bit of a directory runs nothing: it gives nobody access.
    let access = if directory { 0o077 } else { 0o6077 };
    if taken.mode & access & !mode != 0 || lost_sticky {
        Given::Wider(taken)
    } else if taken.mode == mode && taken.owner == wanted {
        Given::Whole
    } else {
        Given::Less(taken)
    }
}

/// How [`Output::prepare_directory`] found a directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Found {
    /// Made by this restore.
    Made,
    /// There.
    Existing {
        /// Above what is selected, with more access than on record, and
        /// taken as it is (`wider_modes`): what it has.
        wider: Option<Taken>,
        /// Opened to its owner for the restore: the mode it had, which it
        /// gets back ([`Output::put_back_mode`]).
        opened: Option<u32>,
    },
}

/// What is said, after `err`, of a directory that could not be opened: one
/// the restorer may not read is not opened, even to be written in.
fn unreadable(err: Errno) -> &'static str {
    if err == Errno::ACCESS {
        " (a directory is opened to be restored into: whoever restores has to be allowed to \
         read it, and to search the directories on the way)"
    } else {
        ""
    }
}

/// Leave `directory` to its owner alone, with `mode` (owner bits alone),
/// and say what came of it, as the directory tells it after.
fn narrow(directory: &File, mode: u32) -> String {
    match rustix::fs::fchmod(directory, as_mode(mode))
        .and_then(|()| fstat(directory))
        .map(|stat| permissions_of(&stat))
    {
        Ok(now) if !gives_more(now, 0o700) => {
            format!(", so it was left to its owner alone (mode {now:04o})")
        }
        Ok(now) => format!(", and it kept mode {now:04o}"),
        Err(err) => format!(", and it could not be left to its owner alone: {err}"),
    }
}

/// Whether the restorer is of the group `gid`.
fn is_of_group(gid: u32) -> bool {
    rustix::process::getegid().as_raw() == gid
        || rustix::process::getgroups()
            .is_ok_and(|groups| groups.iter().any(|group| group.as_raw() == gid))
}

/// What a directory of the backup was found to be when it was settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Settled {
    /// Made by this restore: it took the attributes on record, or what of
    /// them it could.
    Applied(Given),
    /// It was there, and is the restorer's own (or `overwrite` was given):
    /// it has the attributes on record, or what of them it could take, and
    /// `changed` when it was given them now.
    Found { given: Given, changed: bool },
    /// It was there, of another owner, and has the mode (and, when the owner
    /// is given, the owner) on record, as this restore would give it: it is
    /// left as it is (`Given::Less` when it is not its recorded owner's or
    /// group's).
    Kept(Given),
    /// It was there, of another owner, with another mode or owner, and is
    /// left alone: only `overwrite` gives it those on record.
    Differs,
}

impl Output {
    /// Open the directory `root` to restore into, and make it and the
    /// directories above it that are missing.
    ///
    /// # Errors
    /// Returns an error if the directory is one of those to keep out of or is
    /// inside one, if it cannot be made or opened, or if it cannot be told
    /// what one of those to keep out of is.
    #[cfg(test)]
    pub(super) fn open(root: &Path, options: OutputOptions) -> Result<Arc<Self>> {
        Self::open_with_queue(
            root,
            options,
            Directories::in_memory()?,
            crate::utils::file_flags::System::NATIVE,
        )
    }

    pub(super) fn open_with_queue(
        root: &Path,
        options: OutputOptions,
        directories: Directories,
        system: crate::utils::file_flags::System,
    ) -> Result<Arc<Self>> {
        let OutputOptions {
            overwrite,
            wider_modes,
            kept_out,
            held,
            kept_free,
        } = options;
        let mut names = Vec::new();
        for path in kept_free {
            let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(anyhow!("{} names no file", escaped_path(&path)));
            };
            match rustix::fs::stat(directory) {
                Ok(held) => names.push((inode_of(&held), name.to_os_string())),
                // A published restore may have no local catalog directory.
                // The caller still protects these paths by name.
                Err(Errno::NOENT | Errno::NOTDIR) => {}
                Err(err) => {
                    return Err(anyhow!(
                        "Cannot tell what {} is, which belongs to the backup: {err}",
                        escaped_path(directory)
                    ));
                }
            }
        }
        let kept_free = names;
        let mut identities: HashSet<_> = held.into_iter().collect();
        for path in &kept_out {
            match lstat(path) {
                Ok(stat) => {
                    identities.insert(inode_of(&stat));
                }
                // One that is not there has nothing that could be it; where a
                // file would make it, the caller goes by its path.
                Err(Errno::NOENT | Errno::NOTDIR) => {}
                // Not knowing is not the same: a file could be written into it
                // under another name.
                Err(err) => {
                    return Err(anyhow!(
                        "Cannot tell what {} is, which belongs to the backup: {err}",
                        escaped_path(path)
                    ));
                }
            }
        }

        let root_path = std::path::absolute(root)?;
        let mut root_parents = Vec::new();
        let (root, root_made) = open_root(
            &root_path,
            &identities,
            &kept_free,
            wider_modes,
            &mut root_parents,
        )
        .map_err(|err| anyhow!("Cannot restore into {}: {err}", escaped_path(root)))?;
        // Made here, it takes the attributes of a source of `/`; one that was
        // there is the restorer's, and keeps its own.
        let mut files = Files::default();
        if root_made {
            files.made.insert(inode_of(&fstat(&root)?));
        }
        let mut nonce = [0; 16];
        rand::rng().fill_bytes(&mut nonce);

        Ok(Arc::new(Self {
            flags: Flags::new(system),
            root,
            root_path,
            root_parents,
            directories,
            overwrite,
            wider_modes,
            kept_out: identities,
            kept_free,
            nonce: u128::from_le_bytes(nonce),
            sequence: AtomicU64::new(0),
            root_made,
            files: Mutex::new(files),
            plan: Mutex::default(),
            volume_owners: Mutex::new(HashMap::new()),
            stagings: Mutex::new(HashMap::new()),
            left_behind: Mutex::new(Vec::new()),
            #[cfg(test)]
            stop: super::stop::current(),
            #[cfg(test)]
            rename_refused: false.into(),
        }))
    }

    /// Called after the staging names are removed and while directories
    /// can still be opened in their working modes.
    pub(super) fn sync_directories(&self) -> Vec<(PathBuf, String)> {
        let lost = self.directories.sync_reached(&self.root, &self.root_path);
        for (path, directory) in self.root_parents.iter().rev() {
            self.directories.sync(directory, path);
        }
        lost
    }

    pub(super) fn sync_result(&self) -> Result<()> {
        self.directories.result()
    }

    /// Whether a test stopped this restore as a kill would: what is dropped
    /// then leaves what it would remove, as a kill leaves it.
    #[cfg(test)]
    pub(super) fn killed(&self) -> bool {
        self.stop.as_ref().is_some_and(|stop| stop.halted())
    }

    pub(super) fn note_left_behind(&self, path: &Path, reason: String) {
        self.left_behind
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((path.to_path_buf(), reason));
    }

    pub(super) fn register_plan(&self, plan: &Arc<Plan>) {
        *self.plan.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(plan);
    }

    fn is_staged(&self, files: &Files, inode: Inode) -> Result<bool> {
        if files.staged.contains(&inode) {
            return Ok(true);
        }
        self.plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
            .map_or(Ok(false), |plan| plan.is_staged(inode))
    }

    pub(super) fn staged_in_plan(&self, parked: &Parked) {
        let mut files = self.files();
        for inode in parked.identities() {
            files.staged.remove(&inode);
        }
    }

    fn files(&self) -> std::sync::MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The name of the temporary file with the number `sequence`.
    fn temporary_name(&self, sequence: u64) -> OsString {
        OsString::from(format!(
            "{TEMPORARY_PREFIX}{:032x}.{sequence}.tmp",
            self.nonce
        ))
    }

    /// Make the temporary file for the file that `names` leads to from the
    /// root: the directories on the way, which are made where they are
    /// missing, and the name of the file last. Without `overwrite`, a name
    /// that is taken is left alone, and nothing is made for it.
    ///
    /// # Errors
    /// Returns an error if a name on the way is something else than a
    /// directory or is a directory of the backup, if the temporary file cannot
    /// be made, or if something that is never replaced has the name.
    pub(super) fn stage(self: &Arc<Self>, names: &[OsString]) -> Result<Stage> {
        self.stage_with(names, false)
    }

    pub(super) fn stage_parkable(self: &Arc<Self>, names: &[OsString]) -> Result<Stage> {
        self.stage_with(names, true)
    }

    fn stage_with(self: &Arc<Self>, names: &[OsString], parkable: bool) -> Result<Stage> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };

        let (directory, so_far) = self.open_parents(parents)?;
        may_have_name(&self.kept_free, &directory, name)?;

        // What has the name now is what would be found when the file is put
        // in place: told before its content is fetched for nothing. (The step
        // that puts the file in place looks again.)
        if !self.overwrite
            && self
                .in_place(&directory, name, FileType::RegularFile, &self.files())?
                .is_some()
        {
            return Ok(Stage::Exists);
        }

        let (staging, temporary, file) = if parkable {
            self.new_parkable(&directory, &so_far)
        } else {
            self.staged_in(&directory, &so_far)
        }
        .map_err(|err| anyhow!("cannot create a file in its directory: {err:#}"))?;
        Ok(Stage::At(self.staged(
            directory,
            name.clone(),
            staging,
            temporary,
            file,
        )))
    }

    fn new_parkable(
        &self,
        directory: &OwnedFd,
        so_far: &Path,
    ) -> Result<(Arc<Staging>, Temporary, OwnedFd)> {
        let at = inode_of(&fstat(directory)?);
        let staging = Arc::new(Staging {
            shared: false,
            parent: directory.try_clone()?,
            at,
            so_far: so_far.to_path_buf(),
            private: self.create_private(directory)?,
        });
        match self.create_temporary(&staging.private) {
            Ok((temporary, file)) => Ok((staging, temporary, file)),
            Err(err) => {
                self.remove_private(directory, &staging.private)
                    .map_err(|left| anyhow!("{err:#} (and {left:#})"))?;
                Err(err)
            }
        }
    }

    fn staged(
        self: &Arc<Self>,
        directory: OwnedFd,
        name: OsString,
        staging: Arc<Staging>,
        temporary: Temporary,
        file: OwnedFd,
    ) -> Staged {
        let file = Arc::new(OpenFile {
            file: File::from(file),
            staging_use: StagingUse {
                output: self.clone(),
                staging: staging.clone(),
                remove: true.into(),
            },
        });
        Staged {
            output: self.clone(),
            directory,
            so_far: staging.so_far.clone(),
            staging,
            name,
            temporary,
            file,
            settled: false,
        }
    }

    /// Reopen a file by its recorded names and identities, without following links.
    pub(super) fn reopen(self: &Arc<Self>, names: &[OsString], parked: &Parked) -> Result<Staged> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let (directory, staging) = self.reopen_staging(parents, parked)?;
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = openat(&staging.private.fd, &parked.file.name, flags, Mode::empty())?;
        let stat = fstat(&file)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && inode_of(&stat) == parked.file.inode
                && metadata::no_inherited(file.as_fd()),
            "the temporary file changed during the restore"
        );
        Ok(self.staged(directory, name.clone(), staging, parked.file.clone(), file))
    }

    pub(super) fn check_parked_place(&self, names: &[OsString], parked: &Parked) -> Result<()> {
        let (_, parents) = names
            .split_last()
            .ok_or_else(|| anyhow!("there is no file name"))?;
        self.reopen_staging(parents, parked).map(drop)
    }

    fn reopen_staging(
        &self,
        parents: &[OsString],
        parked: &Parked,
    ) -> Result<(OwnedFd, Arc<Staging>)> {
        let (directory, so_far) = self.walk(parents, false)?;
        ensure!(
            inode_of(&fstat(&directory)?) == parked.parent,
            "the directory of the file changed during the restore"
        );
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(&directory, &parked.private.name, flags, Mode::empty())?;
        let stat = fstat(&fd)?;
        ensure!(
            inode_of(&stat) == parked.private.inode
                && metadata::no_inherited(fd.as_fd())
                && (self.wider_modes || !gives_more(permissions_of(&stat), 0o700)),
            "the temporary directory changed during the restore"
        );
        let staging = Arc::new(Staging {
            shared: false,
            parent: directory.try_clone()?,
            at: parked.parent,
            so_far,
            private: Private {
                name: parked.private.name.clone(),
                inode: parked.private.inode,
                fd,
                entry_inode: Mutex::new(None),
            },
        });
        Ok((directory, staging))
    }

    pub(super) fn discard_parked(&self, names: &[OsString], parked: &Parked) -> Result<()> {
        let (_, parents) = names
            .split_last()
            .ok_or_else(|| anyhow!("there is no file name"))?;
        let (directory, staging) = self.reopen_staging(parents, parked)?;
        match remove_own(&staging.private, &parked.file.name, parked.file.inode) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(err) => {
                self.files().staged.extend(parked.identities());
                return Err(err.into());
            }
        }
        self.remove_private(&directory, &staging.private)
    }

    /// Whether the directory restored into was made by this restore: only
    /// then does it take the attributes of a source of `/`.
    pub(super) fn made_root(&self) -> bool {
        self.root_made
    }

    /// Give the file `origin` the name `names` as well (a hard link), the way
    /// [`Output::stage`] and [`Staged::publish`] give a file its name: the
    /// link is made in the staging of its directory, checked to be `origin`,
    /// and put in place from there.
    ///
    /// # Errors
    /// Returns an error if the place of the name cannot be used, or if the
    /// link that was made could not be put in place or removed.
    pub(super) fn link(self: &Arc<Self>, names: &[OsString], origin: &Origin) -> Result<Linked> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let (directory, so_far) = self.open_parents(parents)?;
        may_have_name(&self.kept_free, &directory, name)?;
        if !self.overwrite
            && self
                .in_place(&directory, name, FileType::RegularFile, &self.files())?
                .is_some()
        {
            return Ok(Linked::Exists);
        }

        if flags::blocks_replacement(origin.held.as_fd()) {
            return Ok(Linked::Apart("its file flags block linking".to_owned()));
        }
        if metadata::file_denies_delete(origin.held.as_fd()) {
            return Ok(Linked::Apart("its access ACL denies deletion".to_owned()));
        }
        let staging = match self.staging_in(&directory, &so_far) {
            Ok(staging) => staging,
            Err(err) => return Ok(Linked::Apart(format!("{err:#}"))),
        };
        let _use = StagingUse {
            output: self.clone(),
            staging: staging.clone(),
            remove: true.into(),
        };
        let temporary = Temporary {
            name: self.temporary_name(self.sequence.fetch_add(1, Ordering::Relaxed)),
            inode: origin.inode,
        };
        let private = &staging.private;
        // Not across volumes, nor past the links a file takes: written apart.
        if let Err(err) = linkat(
            &origin.directory,
            &origin.name,
            &private.fd,
            &temporary.name,
            AtFlags::empty(),
        ) {
            return Ok(Linked::Apart(format!("cannot link it: {err}")));
        }
        // The name of the file may have been given to another since (not its
        // number: the file is held open).
        match statat(&private.fd, &temporary.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if inode_of(&stat) == origin.inode => {}
            looked => {
                let removed = match looked {
                    Ok(stat) => remove_own(private, &temporary.name, inode_of(&stat)),
                    Err(err) => Err(err),
                };
                let left = removed.err().map_or_else(String::new, |err| {
                    let path = so_far.join(&staging.private.name).join(&temporary.name);
                    format!(" (and {} was not removed: {err})", escaped_path(&path))
                });
                return Ok(Linked::Apart(format!(
                    "the file it is another name of was changed during the restore{left}"
                )));
            }
        }

        let mut moved = false;
        let placed = self.put_in_place(
            private,
            &directory,
            None,
            &temporary,
            name,
            FileType::RegularFile,
            &mut moved,
        );
        // Still there unless it was moved: a rename onto another name of the
        // file leaves it, and it is removed.
        let removed = {
            let _files = self.files();
            match remove_own(private, &temporary.name, temporary.inode) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(Errno::EXIST) if moved => Ok(()),
                Err(err) => Err(err),
            }
        };
        if let Err(err) = removed {
            let left = escaped_path(&so_far.join(&staging.private.name).join(&temporary.name));
            let cause = match placed {
                Ok(_) => "it is in place".to_string(),
                Err(cause) => format!("{cause:#}"),
            };
            return Err(anyhow!("{cause} (and {left} was not removed: {err})"));
        }
        Ok(match placed? {
            Published::Linked | Published::Renamed => Linked::Restored,
            Published::Taken => Linked::Exists,
        })
    }

    /// A temporary file in the staging of `directory` (at `so_far`): in
    /// another one if that one is gone (removed by someone who may write in
    /// `directory`).
    fn staged_in(
        &self,
        directory: &OwnedFd,
        so_far: &Path,
    ) -> Result<(Arc<Staging>, Temporary, OwnedFd)> {
        let mut tries = 2;
        loop {
            let staging = self.staging_in(directory, so_far)?;
            match self.create_temporary(&staging.private) {
                Ok((temporary, file)) => return Ok((staging, temporary, file)),
                Err(err) => {
                    tries -= 1;
                    // Gone only if its name no longer leads to it.
                    // Gone only if its name is seen to lead nowhere, or
                    // elsewhere: a look that fails tells nothing.
                    let gone = err.downcast_ref::<Errno>() == Some(&Errno::NOENT)
                        && match statat(directory, &staging.private.name, AtFlags::SYMLINK_NOFOLLOW)
                        {
                            Ok(stat) => inode_of(&stat) != staging.private.inode,
                            Err(look) => look == Errno::NOENT,
                        };
                    if gone {
                        self.forget_staging(&staging);
                    } else if let Err(left) = self.leave_staging(&staging) {
                        return Err(anyhow!("{err:#} (and {left:#})"));
                    }
                    if !gone || tries == 0 {
                        return Err(err);
                    }
                }
            }
        }
    }

    /// Open the directories `parents` lead to from the root, one at a time,
    /// and make those that are missing (they are known as made by this
    /// restore). With the last one, and its path below the root.
    fn open_parents(&self, parents: &[OsString]) -> Result<(OwnedFd, PathBuf)> {
        self.walk(parents, true)
    }

    /// Open the directories `parents` lead to from the root, one at a time,
    /// making those that are missing when `create`; each is checked on the
    /// way: not a link, not a directory of the backup, not one that another
    /// path of this restore reached, and, when this restore made it, its
    /// own. With the last one, and its path below the root.
    fn walk(&self, parents: &[OsString], create: bool) -> Result<(OwnedFd, PathBuf)> {
        let mut directory = self.root.try_clone()?;
        let mut here = None;
        let mut so_far = PathBuf::new();
        for parent in parents {
            so_far.push(parent);
            let at = |err: anyhow::Error| anyhow!("{}: {err}", escaped_path(&so_far));
            match here {
                Some(inode) => keep_name_free(&self.kept_free, inode, parent),
                None => may_have_name(&self.kept_free, &directory, parent),
            }
            .map_err(at)?;
            let (next, made) = if create {
                open_directory(&directory, parent).map_err(at)?
            } else {
                let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                let opened = openat(&directory, parent.as_os_str(), flags, Mode::empty()).map_err(
                    |err| {
                        at(anyhow!(
                            "cannot open the directory: {err}{}",
                            unreadable(err)
                        ))
                    },
                )?;
                (opened, false)
            };
            let stat = fstat(&next)?;
            let inode = inode_of(&stat);
            if self.kept_out.contains(&inode) {
                return Err(at(anyhow!("{BELONGS_TO_THE_BACKUP}")));
            }
            // A volume with short names (FAT) may give a directory of the
            // backup the name of one this restore makes its files in.
            if self.is_staged(&self.files(), inode)? {
                return Err(at(anyhow!(
                    "its name is, on this filesystem, the name of a temporary directory of this \
                     restore"
                )));
            }
            // Made here, it is the restore's: one of another owner is
            // something that took its name since.
            if made && !self.is_made_here(&directory, &stat).map_err(at)? {
                return Err(at(anyhow!(
                    "what has its name is not the directory that was made: its directory was \
                     changed during the restore"
                )));
            }
            if made && !metadata::clear_inherited(next.as_fd()) {
                return Err(at(unremoved_acl(&directory, parent, inode)));
            }
            // Asked to be its owner's alone, it is that, or the volume keeps
            // no modes: nothing is written into it then unless that is asked.
            // It is removed again: a restore that tries again makes it again,
            // and checks it again.
            if made && !self.wider_modes && gives_more(permissions_of(&fstat(&next)?), 0o700) {
                let left = match remove_directory(&directory, parent, inode) {
                    Ok(()) => String::new(),
                    Err(err) => format!(" (and it was not removed: {err})"),
                };
                return Err(at(anyhow!("{WIDER}{left}")));
            }
            directory = next;
            // One physical directory may have several spellings on this
            // volume. Remember the first and sync that directory once.
            self.directories.remember(inode, &so_far).map_err(at)?;
            here = Some(inode);
            if made {
                self.files().made.insert(inode);
            }
        }
        Ok((directory, so_far))
    }

    /// Make the directory that `names` leads to from the root, and the
    /// directories on the way that are missing. One that is there is used:
    /// selected and the restorer's own ([`is_own`]), or with `overwrite`, it
    /// takes its attributes when it is settled, and gives nobody more until
    /// then; otherwise it is used as it is.
    ///
    /// # Errors
    /// Returns an error if a name on the way, or the name itself, is
    /// something else than a directory, or is a directory of the backup.
    /// What it is, to settle it as that and nothing else.
    ///
    /// `above`: it is not selected, but above what is, and this is the name
    /// below it on the way.
    #[cfg(test)]
    pub(super) fn make_directory(
        &self,
        names: &[OsString],
        attributes: &Attributes,
        above: Option<&OsStr>,
    ) -> Result<(Inode, Found)> {
        self.prepare_directory(names, attributes, above, Some(&Metadata::default()))
    }

    pub(super) fn prepare_directory(
        &self,
        names: &[OsString],
        attributes: &Attributes,
        above: Option<&OsStr>,
        metadata: Option<&Metadata>,
    ) -> Result<(Inode, Found)> {
        let selected = above.is_none();
        let (directory, _) = self.open_parents(names)?;
        let stat = fstat(&directory)?;
        let inode = inode_of(&stat);
        if self.files().made.contains(&inode) {
            if metadata.is_none_or(Metadata::uses_whole) {
                private_directory(&directory, &stat)?;
            }
            return Ok((inode, Found::Made));
        }
        let mut now = permissions_of(&stat);
        let root = rustix::process::geteuid().is_root();
        let mut before = TakenDirectory {
            mode: now,
            had_access: false,
            had_owner_and_time: as_restored(&stat, attributes, root, false),
            compared_before_close: None,
        };
        let mut recorded = mode_for(attributes, stat.st_uid, stat.st_gid);
        if selected && metadata.is_none() {
            recorded &= 0o700;
        }
        // Without the ACL that kept somebody out, the mode on record is too
        // much, both to be filled with and to be used as it is.
        if let Some(metadata) = metadata {
            recorded = metadata.mode_without_acl(directory.as_fd(), attributes, &stat, recorded);
        }
        let blocked = flags::blocks_children(directory.as_fd());
        if blocked && self.overwrite && selected {
            return Err(anyhow!(flags::BLOCKED));
        }
        let taken = selected && !blocked && (self.overwrite || is_own(&stat, attributes));
        let above = if blocked { None } else { above };
        let whole = metadata::whole_access(directory.as_fd())?;
        if let Some((kind, value)) = whole {
            if taken && self.overwrite {
                let file = File::from(directory.try_clone()?);
                before.compared_before_close =
                    metadata.map(|metadata| metadata.compare(&file, attributes, &stat, true).1);
                let private = Attributes {
                    mode: 0o700,
                    ..*attributes
                };
                Metadata::close_whole(&file, &private)?;
                now = permissions_of(&fstat(&directory)?);
            } else {
                let acl = Acl {
                    kind,
                    value: &value,
                };
                let same = metadata
                    .is_some_and(|metadata| metadata.recorded_whole(acl, attributes, &stat));
                let wider = gives_more(now, recorded);
                if !same && !acl.deny_only() {
                    return Err(directory_too_wide(now, recorded, true, selected));
                }
                if !taken {
                    if wider
                        && (selected
                            || !self.wider_modes
                            || metadata.is_some_and(Metadata::uses_whole))
                    {
                        return Err(directory_too_wide(now, recorded, false, selected));
                    }
                    return self.keep_directory(&directory, &stat, above, wider);
                }
                if kind == NFS4_ACL {
                    if wider {
                        return Err(directory_too_wide(now, recorded, true, selected));
                    }
                } else if wider || (!root && now & 0o700 != 0o700) {
                    let mode = directory_filling_mode(now, recorded, root);
                    rustix::fs::fchmod(&directory, as_mode(mode))?;
                    let actual = permissions_of(&fstat(&directory)?);
                    if gives_more(actual, mode) {
                        return Err(directory_too_wide(actual, recorded, false, selected));
                    }
                }
                self.files().taken.insert(inode, before);
                return self.keep_directory(&directory, &stat, above, false);
            }
        } else if !taken {
            let wider_acl = metadata.is_some_and(|metadata| {
                metadata.wider_access_acl(directory.as_fd(), None, attributes, &stat)
            });
            let wider = gives_more(now, recorded) || wider_acl;
            if wider
                && (selected || !self.wider_modes || metadata.is_some_and(Metadata::uses_whole))
            {
                return Err(directory_too_wide(now, recorded, wider_acl, selected));
            }
            return self.keep_directory(&directory, &stat, above, wider);
        } else {
            before.had_access =
                metadata.is_some_and(|metadata| metadata.has_access(directory.as_fd()));
        }

        self.prepare_taken_directory(&directory, &stat, now, recorded, attributes, metadata)?;
        self.files().taken.insert(inode, before);
        self.keep_directory(&directory, &stat, above, false)
    }

    fn keep_directory(
        &self,
        directory: &OwnedFd,
        stat: &rustix::fs::Stat,
        above: Option<&OsStr>,
        wider: bool,
    ) -> Result<(Inode, Found)> {
        let opened = match above {
            Some(next) => self.open_to_owner(directory, stat, next)?,
            None => None,
        };
        Ok((
            inode_of(stat),
            Found::Existing {
                wider: wider.then_some(Taken {
                    mode: permissions_of(stat),
                    owner: (stat.st_uid, stat.st_gid),
                }),
                opened,
            },
        ))
    }

    fn prepare_taken_directory(
        &self,
        directory: &OwnedFd,
        stat: &rustix::fs::Stat,
        now: u32,
        recorded: u32,
        attributes: &Attributes,
        metadata: Option<&Metadata>,
    ) -> Result<()> {
        // Taken, it takes its attributes at the end. Until then it
        // gives nobody but its owner more than the mode on record, with the
        // sticky bit it has or is to have; and its owner may write in it, so
        // that what is restored into it can be (a restore again into a tree
        // it made gave such a directory its mode, which may not let it).
        // Root needs no such mode to write.
        // Its set-id bits are left to the settle: they give nobody access.
        let root = rustix::process::geteuid().is_root();
        let mut mode = directory_filling_mode(now, recorded, root);
        mode = metadata::closed_with_its_mask(directory.as_fd(), now, mode);
        // Nor an ACL that gives somebody more, until it is settled.
        if metadata.is_none_or(|metadata| {
            metadata.wider_access_acl(directory.as_fd(), Some(mode), attributes, stat)
        }) {
            mode &= if metadata.is_none() { 0o700 } else { 0o1700 };
        }
        if gives_more(now, mode)
            || (!root && now & 0o700 != 0o700)
            || (metadata.is_none() && now != mode)
        {
            rustix::fs::fchmod(directory, as_mode(mode))
                // FreeBSD keeps no set-group-id bit for a group the owner has left.
                .or_else(|err| match mode & 0o1777 {
                    plain if plain != mode => rustix::fs::fchmod(directory, as_mode(plain)),
                    _ => Err(err),
                })
                .map_err(|err| anyhow!("cannot write in it: {err}"))?;
            let taken = permissions_of(&fstat(directory)?);
            // With `wider_modes`, a volume that keeps no modes is taken as it
            // is: the settle tells the directory as wider.
            if gives_more(taken, mode)
                && (!self.wider_modes || metadata.is_none_or(Metadata::uses_whole))
            {
                return Err(anyhow!(
                    "it keeps a wider mode ({taken:04o}) than it was given ({mode:04o}), so \
                     nothing is restored into it"
                ));
            }
        }
        Ok(())
    }

    pub(super) fn keep_directory_private(&self, names: &[OsString], made: Inode) -> Result<()> {
        let (directory, path) = self.walk(names, false)?;
        let stat = fstat(&directory)?;
        anyhow::ensure!(
            inode_of(&stat) == made,
            "the directory changed during restore"
        );
        let files = self.files();
        if files.made.contains(&made) || files.taken.contains_key(&made) {
            drop(files);
            if has_nfs4_acl(directory.as_fd())? {
                return Err(directory_too_wide(permissions_of(&stat), 0o700, true, true));
            }
            let result = private_directory(&directory, &stat);
            self.directories
                .sync_metadata(File::from(directory), self.root_path.join(path));
            result?;
        }
        Ok(())
    }

    /// The directory files that are put in `directory` (at `so_far` below
    /// the root) are made in: nobody else may open what is in it, so a file
    /// is out of reach until it has its content and its attributes, whatever
    /// a change of mode gives on the volume. Made in `directory`, it is on
    /// its volume, and a file is moved out of it without a copy.
    ///
    /// # Errors
    /// Returns an error if it cannot be made, or made the restore's alone.
    fn staging_in(&self, directory: &OwnedFd, so_far: &Path) -> Result<Arc<Staging>> {
        let at = inode_of(&fstat(directory)?);
        let mut stagings = self.stagings.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((staging, users)) = stagings.get_mut(&at) {
            ensure!(
                metadata::no_inherited(staging.private.fd.as_fd()),
                "the temporary directory changed during the restore"
            );
            *users += 1;
            return Ok(staging.clone());
        }
        let staging = Arc::new(Staging {
            shared: true,
            parent: directory.try_clone()?,
            at,
            so_far: so_far.to_path_buf(),
            private: self.create_private(directory)?,
        });
        stagings.insert(at, (staging.clone(), 1));
        Ok(staging)
    }

    /// Done with `staging` for one file: removed when no other file is in
    /// it.
    ///
    /// # Errors
    /// Returns an error if it was the last, and could not be removed.
    fn leave_staging(&self, staging: &Arc<Staging>) -> Result<()> {
        if staging.shared {
            let mut stagings = self.stagings.lock().unwrap_or_else(PoisonError::into_inner);
            match stagings.get_mut(&staging.at) {
                Some((held, users)) if Arc::ptr_eq(held, staging) => {
                    *users -= 1;
                    if *users > 0 {
                        return Ok(());
                    }
                    stagings.remove(&staging.at);
                }
                // Forgotten already (see [`Output::forget_staging`]).
                _ => return Ok(()),
            }
        }
        self.remove_private(&staging.parent, &staging.private)
    }

    /// Forget `staging`, which is gone: the next file in its directory
    /// makes another.
    fn forget_staging(&self, staging: &Arc<Staging>) {
        let mut stagings = self.stagings.lock().unwrap_or_else(PoisonError::into_inner);
        if stagings
            .get(&staging.at)
            .is_some_and(|(held, _)| Arc::ptr_eq(held, staging))
        {
            stagings.remove(&staging.at);
            // Unlinked: nothing reaches it by name, and its number may be
            // another directory's next.
            self.files().staged.remove(&staging.private.inode);
        }
    }

    /// Remove what is left of the directories files were made in
    /// ([`Output::staging_in`]): none, unless a file was not closed. With
    /// each that could not be removed, then or when its last file was
    /// closed: the path of its directory below the root, and why.
    pub(super) fn remove_stagings(&self) -> Vec<(PathBuf, String)> {
        let stagings: Vec<Arc<Staging>> = self
            .stagings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, (staging, _))| staging)
            .collect();
        let mut left = std::mem::take(
            &mut *self
                .left_behind
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        left.extend(stagings.iter().filter_map(|staging| {
            self.remove_private(&staging.parent, &staging.private)
                .err()
                .map(|err| (staging.so_far.clone(), format!("{err:#}")))
        }));
        left
    }

    /// Open `directory`, which `stat` tells of, above what is selected, to
    /// its owner for the restore, with `overwrite`, when the restorer is its
    /// owner and may not write in it: with the mode it had, to give back
    /// ([`Output::put_back_mode`]).
    ///
    /// # Errors
    /// Returns an error if it cannot be opened, or not without losing a bit
    /// it has for good.
    fn open_to_owner(
        &self,
        directory: &OwnedFd,
        stat: &rustix::fs::Stat,
        next: &OsStr,
    ) -> Result<Option<u32>> {
        let now = permissions_of(stat);
        let me = rustix::process::geteuid();
        // Root needs no mode to write; only its owner may change its mode,
        // and for another the write itself tells.
        if !self.overwrite || me.is_root() || stat.st_uid != me.as_raw() || now & 0o700 == 0o700 {
            return Ok(None);
        }
        // Gone through to a directory that is there, it is only searched.
        if statat(directory, next, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|below| FileType::from_raw_mode(below.st_mode) == FileType::Directory)
        {
            return Ok(None);
        }
        if has_nfs4_acl(directory.as_fd())? {
            return Err(directory_too_wide(now, now | 0o700, true, false));
        }
        // A change of mode by an owner who is not of its group takes its
        // set-group-id bit away, and the mode given back would not have it.
        if now & 0o2000 != 0 && !is_of_group(stat.st_gid) {
            return Err(anyhow!(
                "its owner may not write in it, and it cannot be opened without losing its \
                 set-group-id bit (the restorer is not of its group)"
            ));
        }
        rustix::fs::fchmod(directory, as_mode(now | 0o700))
            .map_err(|err| anyhow!("cannot write in it: {err}"))?;
        let opened = fstat(directory).map(|stat| permissions_of(&stat));
        if opened == Ok(now | 0o700) {
            return Ok(Some(now));
        }
        // Whatever went wrong, it is given back the mode it had, and what it
        // has then is told.
        let back = rustix::fs::fchmod(directory, as_mode(now))
            .and_then(|()| fstat(directory))
            .map(|stat| permissions_of(&stat));
        let why = match opened {
            Ok(took) => format!("it took {took:04o}"),
            Err(err) => format!("its mode could not be read: {err}"),
        };
        let back = match back {
            Ok(has) if has == now => String::new(),
            Ok(has) => format!(" (and it has {has:04o} now)"),
            Err(err) => format!(" (and it was not given it back: {err})"),
        };
        Err(anyhow!(
            "it cannot be opened to its owner without losing its mode {now:04o} ({why}){back}"
        ))
    }

    /// Give the directory that `names` leads to, which
    /// [`Output::prepare_directory`] found as `made` and opened to its owner,
    /// the mode it had, `before`.
    ///
    /// # Errors
    /// Returns an error if it is not there, is another directory now, or
    /// does not take it.
    pub(super) fn put_back_mode(&self, names: &[OsString], made: Inode, before: u32) -> Result<()> {
        let (directory, path) = self.walk(names, false)?;
        let stat = fstat(&directory)?;
        if inode_of(&stat) != made {
            return Err(anyhow!(
                "it is not the directory that was found: its directory was changed during the \
                 restore"
            ));
        }
        if has_nfs4_acl(directory.as_fd())? {
            let now = permissions_of(&stat);
            if now == before {
                return Ok(());
            }
            return Err(directory_too_wide(now, before, true, false));
        }
        rustix::fs::fchmod(&directory, as_mode(before))
            .map_err(|err| anyhow!("cannot give it back its mode {before:04o}: {err}"))?;
        let stat = fstat(&directory);
        self.directories
            .sync_metadata(directory, self.root_path.join(path));
        let now = permissions_of(&stat?);
        if now != before {
            return Err(anyhow!(
                "it did not take back its mode {before:04o} (it has {now:04o})"
            ));
        }
        Ok(())
    }

    /// Give the directory that `names` leads to from the root, which
    /// [`Output::prepare_directory`] found to be `made`, its `attributes`, if
    /// this restore made it, if it took it as the restorer's own, or with
    /// `overwrite`; `owner`: its owner and group as well. It is reached as
    /// it was then, every directory on the way checked again. With the
    /// temporary directories of another restore in one that was there (one
    /// that was stopped, or one that still runs): left as they are.
    ///
    /// # Errors
    /// Returns an error if it is not there, is another directory now, or
    /// does not take them.
    #[cfg(test)]
    pub(super) fn settle_directory(
        &self,
        names: &[OsString],
        made: Inode,
        attributes: &Attributes,
        owner: bool,
    ) -> Result<(Settled, Vec<OsString>)> {
        let (settled, stale, _) = self.settle_directory_metadata(
            names,
            made,
            attributes,
            owner,
            &Metadata::default(),
            true,
        )?;
        Ok((settled, stale))
    }

    pub(super) fn settle_directory_metadata(
        &self,
        names: &[OsString],
        made: Inode,
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
        cleared_below: bool,
    ) -> Result<(Settled, Vec<OsString>, Problems)> {
        let (directory, path) = self.walk(names, false)?;
        let stat = fstat(&directory)?;
        if inode_of(&stat) != made {
            return Err(anyhow!(
                "it is not the directory that was made: its directory was changed during the \
                 restore"
            ));
        }
        let (found, taken) = {
            let files = self.files();
            (!files.made.contains(&made), files.taken.get(&made).copied())
        };
        let directory = File::from(directory);
        // Both parked files and shared stages must already have been closed.
        // Check names again before installing a list that can strand a stage.
        let flag_cleanup = self.flags.wants_blocking(attributes.flags);
        let withhold_if_left = metadata.blocks_staging();
        let (stale, leftover) = if found || withhold_if_left || flag_cleanup {
            match self.staging_leftovers(&directory, withhold_if_left || flag_cleanup) {
                Err(_) if !found && !withhold_if_left => (Vec::new(), true),
                looked => looked?,
            }
        } else {
            (Vec::new(), false)
        };
        let wanted = mode_for(attributes, stat.st_uid, stat.st_gid);
        let own = taken.filter(|_| is_own(&stat, attributes));
        let flag_path = Path::new("/").join(&path);
        let settled_flags = !leftover && cleared_below;
        let blocked = found && flags::blocks_children(directory.as_fd());
        if blocked && self.overwrite {
            return Err(anyhow!(flags::BLOCKED));
        }
        if found && !self.overwrite && (blocked || own.is_none()) {
            let (_, compared) = metadata.compare(&directory, attributes, &stat, true);
            let as_recorded = (stat.st_uid, stat.st_gid) == (attributes.uid, attributes.gid);
            let same = permissions_of(&stat) == wanted && (as_recorded || !owner);
            let settled =
                if same && (!blocked || (has_mtime(&stat, attributes) && !compared.differs())) {
                    self.flags
                        .kept(&flag_path, attributes.flags, directory.as_fd());
                    Settled::Kept(given(&stat, wanted, (attributes.uid, attributes.gid)))
                } else {
                    Settled::Differs
                };
            return Ok((settled, stale, compared));
        }
        if let Some(before) = own
            && !self.overwrite
            && let Some((kind, value)) = metadata::whole_access(directory.as_fd())?
        {
            let settled = settle_kept_whole_directory(
                &directory,
                &stat,
                attributes,
                metadata,
                Acl {
                    kind,
                    value: &value,
                },
                before,
                owner,
            );
            let settled = settled.map(|(mut settled, problems)| {
                if let Settled::Found { changed, .. } = &mut settled {
                    *changed |= self.flags.give(
                        &flag_path,
                        directory.as_fd(),
                        attributes.flags,
                        settled_flags,
                    );
                }
                (settled, problems)
            });
            self.directories
                .sync_metadata(directory, self.root_path.join(path));
            let (settled, problems) = settled?;
            return Ok((settled, stale, problems));
        }
        let (settled, problems) = self.finish_directory(
            (directory, path, stat),
            attributes,
            owner,
            metadata,
            (found, taken),
            (leftover, cleared_below),
        )?;
        Ok((settled, stale, problems))
    }

    fn finish_directory(
        &self,
        (directory, path, stat): (File, PathBuf, rustix::fs::Stat),
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
        (found, taken): (bool, Option<TakenDirectory>),
        (leftover, cleared_below): (bool, bool),
    ) -> Result<(Settled, Problems)> {
        let give_flags = || {
            self.flags.give(
                &Path::new("/").join(&path),
                directory.as_fd(),
                attributes.flags,
                !leftover && cleared_below,
            )
        };
        // Tell changes since the directory was found, before it was filled.
        let had = |mode| taken.is_some_and(|taken| taken.had_owner_and_time && taken.mode == mode);
        // A matching directory without captured attributes only needs its
        // flags settled.
        if found
            && !self.overwrite
            && metadata.uncaptured()
            && as_restored(&stat, attributes, owner, true)
        {
            let wanted = mode_for(attributes, stat.st_uid, stat.st_gid);
            let flags_changed = give_flags();
            return Ok((
                Settled::Found {
                    given: given(&stat, wanted, (attributes.uid, attributes.gid)),
                    changed: !had(wanted) || flags_changed,
                },
                Problems::default(),
            ));
        }
        let policy = if found && self.overwrite {
            DirectoryWrite::Replace
        } else if let Some(taken) = taken {
            DirectoryWrite::Fill(taken)
        } else {
            DirectoryWrite::New
        };
        let compared = if matches!(policy, DirectoryWrite::Replace) {
            taken
                .and_then(|before| before.compared_before_close)
                .unwrap_or_else(|| metadata.compare(&directory, attributes, &stat, true).1)
        } else {
            Problems::default()
        };
        let applied =
            self.apply_directory(&directory, attributes, owner, metadata, policy, leftover);
        let flags_changed = applied.is_ok() && give_flags();
        self.directories
            .sync_metadata(directory, self.root_path.join(path));
        let (applied, problems, target_mode, added) = applied?;
        let problems = problems.corrected(compared);
        let settled = if found {
            Settled::Found {
                given: applied,
                changed: !had(target_mode) || added || problems.has_corrections() || flags_changed,
            }
        } else {
            Settled::Applied(applied)
        };
        Ok((settled, problems))
    }

    fn apply_directory(
        &self,
        directory: &File,
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
        policy: DirectoryWrite,
        leftover: bool,
    ) -> Result<(Given, Problems, u32, bool)> {
        let preserve = matches!(policy, DirectoryWrite::Fill(_));
        let (applied, mut problems, mode, added) = match apply_extended(
            directory,
            attributes,
            owner,
            metadata,
            Some(policy),
            leftover,
        ) {
            Ok(applied) => applied,
            // A step after its mode may have failed: it is left no wider
            // than it was while it was filled.
            Err(err) => {
                // One whose mode cannot be read is taken as wider.
                let wider = fstat(directory).map_or(true, |now| {
                    let asked = mode_for(attributes, now.st_uid, now.st_gid);
                    let asked =
                        metadata.mode_without_acl(directory.as_fd(), attributes, &now, asked);
                    matches!(
                        given(&now, asked, (attributes.uid, attributes.gid)),
                        Given::Wider(_)
                    )
                });
                if metadata.uses_whole() || self.wider_modes || !wider {
                    return Err(err);
                }
                return Err(anyhow!(
                    "{err:#} (it may give more than on record{})",
                    narrow(directory, 0o700)
                ));
            }
        };
        let applied = match applied {
            Given::Less(taken)
                if !preserve && problems.access_fallback() && taken.mode & 0o6000 != 0 =>
            {
                Given::Wider(taken)
            }
            given => given,
        };
        if let Given::Wider(taken) = applied
            && !self.wider_modes
        {
            // Filled already: it is left to its owner alone, and told.
            return Err(anyhow!(
                "it took a wider mode ({:04o}) than it was given{}: {WIDER}",
                taken.mode,
                narrow(directory, taken.mode & 0o700)
            ));
        }
        let protected =
            metadata.protected(directory, attributes, owner, preserve, &mut problems)?;
        Ok((applied, problems, mode, added || protected))
    }

    /// The names in `directory` of the temporary directories of another
    /// restore (see [`Output::temporary_name`]): one that was stopped left
    /// them, or one that still runs has them. Nothing tells which, so they
    /// are left as they are.
    fn staging_leftovers(
        &self,
        directory: &impl AsFd,
        check_own: bool,
    ) -> Result<(Vec<OsString>, bool)> {
        let own = self.temporary_name(0);
        let own = own
            .as_bytes()
            .get(..TEMPORARY_PREFIX.len() + 33)
            .unwrap_or_default();
        let mut stale = Vec::new();
        let mut own_left = false;
        for entry in rustix::fs::Dir::read_from(directory)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if !is_temporary_name(name) {
                continue;
            }
            let ours = name.as_bytes().starts_with(own);
            if ours && !check_own {
                continue;
            }
            match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Directory => {
                    if ours {
                        own_left = true;
                    } else {
                        stale.push(name.to_os_string());
                    }
                }
                Err(err) if check_own && err != Errno::NOENT => own_left = true,
                _ => {}
            }
        }
        stale.sort();
        let leftover = own_left || !stale.is_empty();
        Ok((stale, leftover))
    }

    /// Make the link or the pipe `special` that `names` leads to from the
    /// root, with `attributes` (`owner`: its owner and group as well). It is
    /// made in a directory of its own that this restore makes for it next to
    /// its place, which nobody else may write in, given its attributes there,
    /// and put in place as a file is ([`Staged::publish`]): without
    /// `overwrite`, never over anything; with it, over a file or a link only.
    /// Without `overwrite`, one that is there already as this restore would
    /// have made it is in place, and left as it is ([`already_made`]).
    /// With what it was given of its attributes.
    ///
    /// # Errors
    /// Returns an error if it cannot be made (a directory on the way is not
    /// one, a pipe on a system where this restore makes none), or something
    /// that is never replaced has its name.
    pub(super) fn make_special(
        &self,
        names: &[OsString],
        special: &Special,
        attributes: &Attributes,
        owner: bool,
    ) -> Result<(Made, Given)> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let (directory, _) = self.open_parents(parents)?;
        may_have_name(&self.kept_free, &directory, name)?;
        let kind = match special {
            Special::Symlink(_) => FileType::Symlink,
            _ => FileType::Fifo,
        };
        let path = || {
            Path::new("/")
                .join(parents.iter().collect::<PathBuf>())
                .join(name)
        };
        if !self.overwrite
            && let Some(stat) = self.in_place(&directory, name, kind, &self.files())?
        {
            let same = already_made(&directory, name, &stat, special, attributes, owner)?;
            if same.0 == Made::InPlace {
                self.flags.kept_bits(
                    &path(),
                    attributes.flags,
                    crate::utils::file_flags::from_stat(&stat).bits(),
                );
            }
            return Ok(same);
        }

        let private = self.create_private(&directory)?;
        let made = self.fill_private(&directory, &private, special, attributes, owner, name, kind);
        let removed = self.remove_private(&directory, &private);
        let settled = removed.is_ok();
        if let Err(left) = removed {
            self.left_behind
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((parents.iter().collect(), format!("{left:#}")));
        }
        let (made, given, held) = made?;
        if made == Made::Restored {
            let path = path();
            if let Some(file) = held {
                if kind == FileType::Symlink {
                    #[cfg(target_os = "linux")]
                    self.flags.withheld(&path, attributes.flags);
                    #[cfg(not(target_os = "linux"))]
                    self.give_link_flags(&path, &file, &directory, name, attributes, settled);
                } else {
                    self.flags.give_file(
                        &path,
                        file.as_fd(),
                        attributes.flags,
                        settled.then_some(1),
                    );
                }
            } else {
                self.flags.withheld(&path, attributes.flags);
            }
        }
        Ok((made, given))
    }

    #[cfg(not(target_os = "linux"))]
    fn give_link_flags(
        &self,
        path: &Path,
        file: &File,
        directory: &OwnedFd,
        name: &OsStr,
        attributes: &Attributes,
        settled: bool,
    ) {
        if let Ok(held) = fstat(file)
            && statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|named| inode_of(&named) == inode_of(&held))
        {
            self.flags.give_link(
                path,
                file.as_fd(),
                attributes.flags,
                settled && held.st_nlink == 1,
            );
        } else {
            self.flags.withheld(path, attributes.flags);
        }
    }

    /// Make `special` in the directory `private` (in `directory`), give it
    /// its `attributes`, and put it in place as `name`.
    #[allow(clippy::too_many_arguments)]
    fn fill_private(
        &self,
        directory: &OwnedFd,
        private: &Private,
        special: &Special,
        attributes: &Attributes,
        owner: bool,
        name: &OsStr,
        kind: FileType,
    ) -> Result<(Made, Given, Option<File>)> {
        let entry = OsStr::new(PRIVATE_ENTRY);
        match special {
            Special::Symlink(target) => symlinkat(target.as_os_str(), &private.fd, entry),
            Special::Fifo => make_fifo(&private.fd, entry),
            _ => return Err(anyhow!("a {} is not restored", special.kind())),
        }
        .map_err(|err| anyhow!("cannot make it: {err}"))?;
        let inode = inode_of(&statat(&private.fd, entry, AtFlags::SYMLINK_NOFOLLOW)?);
        *private
            .entry_inode
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(inode);
        #[cfg(test)]
        if kind == FileType::Symlink {
            run_hook(&BEFORE_LINK_METADATA);
        }
        let (whole, held) = give_attributes(&private.fd, entry, special, attributes, owner, inode)?;
        if let Given::Wider(taken) = whole
            && !self.wider_modes
        {
            return Err(anyhow!(
                "it took a wider mode ({:04o}) than it was given: {WIDER}",
                taken.mode
            ));
        }
        let temporary = Temporary {
            name: entry.to_os_string(),
            inode,
        };
        let mut moved = false;
        let placed =
            self.put_in_place(private, directory, None, &temporary, name, kind, &mut moved)?;
        Ok(match placed {
            Published::Taken => (Made::Exists, Given::Whole, None),
            Published::Linked | Published::Renamed => (Made::Restored, whole, held),
        })
    }

    /// Whether what `stat` tells of, which this restore has just made in
    /// `directory`, has the owner of what the restore makes there: the
    /// restorer, or the owner the volume gives a new file in `directory`.
    fn is_made_here(&self, directory: &OwnedFd, stat: &rustix::fs::Stat) -> Result<bool> {
        if stat.st_uid == rustix::process::geteuid().as_raw() {
            return Ok(true);
        }
        let device = inode_of(stat).0;
        let known = self
            .volume_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&device)
            .copied();
        let owner = if let Some(owner) = known {
            owner
        } else {
            let (on, owner) = self.owner_of_a_new_directory(directory)?;
            if on != device {
                return Err(anyhow!(
                    "cannot tell who owns what is made: it is not on the volume of its directory"
                ));
            }
            self.volume_owners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(device, owner);
            owner
        };
        Ok(owner == stat.st_uid)
    }

    /// The volume of `directory` and the owner it gives a new directory.
    fn owner_of_a_new_directory(&self, directory: &OwnedFd) -> Result<(i128, u32)> {
        check_staging_acl(directory.as_fd())?;
        for _ in 0..TEMPORARY_NAMES_TRIED {
            let name = self.temporary_name(self.sequence.fetch_add(1, Ordering::Relaxed));
            match mkdirat(directory, &name, DIRECTORY_MODE) {
                Ok(()) => {
                    let flags =
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                    let (stat, held) = openat(directory, &name, flags, Mode::empty())
                        .and_then(|opened| Ok((fstat(&opened)?, opened)))
                        .map_err(|err| anyhow!(
                            "cannot tell who owns what is made: {err} (the temporary directory {} is left)",
                            escaped_path(Path::new(&name))
                        ))?;
                    let inode = inode_of(&stat);
                    if !metadata::clear_inherited(held.as_fd()) {
                        return Err(unremoved_acl(directory, &name, inode));
                    }
                    remove_directory(directory, &name, inode).map_err(|err| {
                        anyhow!(
                            "the temporary directory {} was not removed: {err}",
                            escaped_path(Path::new(&name))
                        )
                    })?;
                    return Ok((inode.0, stat.st_uid));
                }
                Err(Errno::EXIST) => {}
                Err(err) => return Err(anyhow!("cannot tell who owns what is made: {err}")),
            }
        }
        Err(Errno::EXIST.into())
    }

    /// Make, in `directory`, a directory under a name that nothing has, that
    /// nobody but the restorer (and root) may write in, and open it: what is
    /// made in it keeps its name until it is moved out.
    fn create_private(&self, directory: &OwnedFd) -> Result<Private> {
        if flags::blocks_children(directory.as_fd()) {
            return Err(anyhow!("its directory has file flags that block staging"));
        }
        check_staging_acl(directory.as_fd())?;
        let mut files = self.files();
        for _ in 0..TEMPORARY_NAMES_TRIED {
            let name = self.temporary_name(self.sequence.fetch_add(1, Ordering::Relaxed));
            match mkdirat(directory, &name, DIRECTORY_MODE) {
                Ok(()) => {}
                Err(Errno::EXIST) => continue,
                Err(err) => {
                    return Err(anyhow!("cannot create a directory in its directory: {err}"));
                }
            }
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let opened = openat(directory, &name, flags, Mode::empty()).and_then(|fd| {
                let stat = fstat(&fd)?;
                Ok((fd, stat))
            });
            let (fd, stat) = match opened {
                Ok(opened) => opened,
                // What has its name cannot be told to be it: it is left.
                Err(err) => {
                    return Err(anyhow!(
                        "cannot open the directory made for it: {err} (the temporary directory \
                         {} is left)",
                        escaped_path(Path::new(&name))
                    ));
                }
            };
            let inode = inode_of(&stat);
            // Something else under its name is left as it is: it is not the
            // restore's to remove.
            // Not known to be the one made, it is left, and named.
            let made_here = self.is_made_here(directory, &stat).map_err(|err| {
                anyhow!(
                    "{err} (the temporary directory {} is left)",
                    escaped_path(Path::new(&name))
                )
            })?;
            if !made_here {
                return Err(anyhow!(
                    "the temporary directory {} is not the one that was made: its directory was \
                     changed during the restore",
                    escaped_path(Path::new(&name))
                ));
            }
            if !metadata::clear_inherited(fd.as_fd()) {
                return Err(unremoved_acl(directory, &name, inode));
            }
            // Nobody else may write in it, whatever a default ACL gave.
            let stat = fstat(&fd)?;
            let alone = |stat: &rustix::fs::Stat| !gives_more(permissions_of(stat), 0o700);
            // A mode the volume does not keep, or a change of mode it
            // refuses, is what `wider_modes` takes; anything else fails.
            let made_alone = if alone(&stat) {
                Ok(())
            } else {
                // Only the change itself may be refused; its mode is then
                // read, or nothing is taken.
                match rustix::fs::fchmod(&fd, DIRECTORY_MODE) {
                    Err(err) => Err((is_owner_not_given(err), format!(": {err}"))),
                    Ok(()) => match fstat(&fd) {
                        Ok(stat) if alone(&stat) => Ok(()),
                        Ok(stat) => Err((
                            true,
                            format!(" (it keeps mode {:04o})", permissions_of(&stat)),
                        )),
                        Err(err) => Err((false, format!(": its mode cannot be read: {err}"))),
                    },
                }
            };
            if let Err((wide, why)) = made_alone
                && !(wide && self.wider_modes)
            {
                let left = match remove_directory(directory, &name, inode) {
                    Ok(()) => String::new(),
                    Err(err) => format!(
                        " (and the temporary directory {} was not removed: {err})",
                        escaped_path(Path::new(&name))
                    ),
                };
                return Err(anyhow!(
                    "the directory made for it cannot be made the restore's alone{why}: \
                     {WIDER}{left}"
                ));
            }
            files.staged.insert(inode);
            return Ok(Private {
                name,
                inode,
                fd,
                entry_inode: Mutex::new(None),
            });
        }

        Err(Errno::EXIST.into())
    }

    /// Remove the directory `private` from `directory`, with what is left in
    /// it.
    fn remove_private(&self, directory: &OwnedFd, private: &Private) -> Result<()> {
        // What it made in it, if anything, and the directory while its name
        // names it: what took the name is not the restore's to remove.
        let inode = *private
            .entry_inode
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let inside = if let Some(inode) = inode {
            match remove_own(private, OsStr::new(PRIVATE_ENTRY), inode) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(err) => Err(err),
            }
        } else {
            Ok(())
        };
        let removed =
            inside.and_then(|()| remove_directory(directory, &private.name, private.inode));
        match removed {
            Ok(()) | Err(Errno::NOENT) => {
                self.files().staged.remove(&private.inode);
                Ok(())
            }
            Err(err) => {
                self.files().staged.insert(private.inode);
                Err(anyhow!(
                    "the temporary directory {} was not removed: {err}",
                    escaped_path(Path::new(&private.name))
                ))
            }
        }
    }

    /// Whether what has the place that `names` leads to from the root is
    /// left alone: what [`Output::stage`] tells as `Stage::Exists`, found
    /// without making anything. Nothing is in a directory that is not there.
    ///
    /// # Errors
    /// Returns an error if a directory on the way cannot be opened, or if what
    /// has the place is not to be taken (see [`Output::stage`]).
    pub(super) fn is_taken(&self, names: &[OsString]) -> Result<bool> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let Some(directory) = self.existing_directory(parents)? else {
            return Ok(false);
        };

        // Nothing is left alone where everything may be replaced.
        if self.overwrite {
            return Ok(false);
        }
        Ok(self
            .in_place(&directory, name, FileType::RegularFile, &self.files())?
            .is_some())
    }

    /// What has the place of the file that `names` leads to from the root,
    /// found without making or changing anything: nothing, a regular file of
    /// `len` bytes, opened without following a link and checked to be the
    /// one looked at (device and file number), to be compared with the file
    /// on record, or something else, which is left alone (as is a file the
    /// restorer may not read: it cannot be compared).
    ///
    /// # Errors
    /// Returns an error if a directory on the way cannot be opened, if what
    /// has the place is not to be taken (see [`Output::stage`]), or if the
    /// file cannot be opened for another reason than that access is denied.
    pub(super) fn examine(&self, names: &[OsString], len: u64) -> Result<Examined> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let Some(directory) = self.existing_directory(parents)? else {
            return Ok(Examined::Missing);
        };
        may_have_name(&self.kept_free, &directory, name)?;
        let Some(stat) = self.in_place(&directory, name, FileType::RegularFile, &self.files())?
        else {
            return Ok(Examined::Missing);
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || u64::try_from(stat.st_size).ok() != Some(len)
        {
            return Ok(Examined::Other);
        }
        #[cfg(test)]
        run_hook(&BEFORE_OPEN);
        // Without waiting: a pipe that took its name since is not a file.
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let file = match openat(&directory, name, flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(Errno::NOENT) => return Ok(Examined::Missing),
            // A link took its name since; or it may not be read (a mode that
            // gives the restorer no read): it cannot be compared, so it is
            // not known to be the file, and is left alone.
            Err(Errno::LOOP | Errno::MLINK | Errno::ACCESS | Errno::PERM) => {
                return Ok(Examined::Other);
            }
            Err(err) => {
                return Err(anyhow!(
                    "cannot open what has its name to compare it with the backup: {err}"
                ));
            }
        };
        let opened = fstat(&file)?;
        if inode_of(&opened) != inode_of(&stat)
            || FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        {
            return Ok(Examined::Other);
        }
        Ok(Examined::File(Box::new(Existing {
            directory,
            name: name.clone(),
            inode: inode_of(&stat),
            file,
            stat: opened,
        })))
    }

    /// Whether `existing`, whose content was read and found to be the one
    /// on record, is in place: when its descriptor tells what it told when
    /// it was opened (its attributes, its length, its number of names), and
    /// its name still leads to it. Nothing of it is changed. Its names that
    /// are there are its own from now (see [`Files::found`]).
    ///
    /// # Errors
    /// Returns an error if it cannot be looked at.
    pub(super) fn keep(&self, existing: &Existing) -> Result<bool> {
        let now = fstat(&existing.file)?;
        let told = |stat: &rustix::fs::Stat| {
            (
                stat.st_mode,
                stat.st_uid,
                stat.st_gid,
                stat.st_size,
                i128::from(stat.st_nlink),
                i128::from(stat.st_mtime),
                i128::from(stat.st_mtime_nsec),
                i128::from(stat.st_ctime),
                i128::from(stat.st_ctime_nsec),
            )
        };
        if told(&now) != told(&existing.stat) || !existing.still_in_place()? {
            return Ok(false);
        }
        self.files().found.insert(existing.inode);
        Ok(true)
    }

    /// What has the place that `names` leads to from the root, found without
    /// making anything or following a link: its device and number, if
    /// anything has it.
    ///
    /// # Errors
    /// Returns an error if a directory on the way cannot be opened, or what
    /// has the place cannot be looked at.
    pub(super) fn inode_at(&self, names: &[OsString]) -> Result<Option<Inode>> {
        let Some((name, parents)) = names.split_last() else {
            return Err(anyhow!("there is no file name"));
        };
        let Some(directory) = self.existing_directory(parents)? else {
            return Ok(None);
        };
        match statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(inode_of(&stat))),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Whether everything that may be there is replaced (`overwrite`).
    pub(super) fn overwrites(&self) -> bool {
        self.overwrite
    }

    /// The directory that `parents` lead to from the root, if it is there:
    /// opened one name at a time, without following a link, and not one of
    /// the backup.
    fn existing_directory(&self, parents: &[OsString]) -> Result<Option<OwnedFd>> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut directory = self.root.try_clone()?;
        let mut so_far = PathBuf::new();
        for parent in parents {
            so_far.push(parent);
            directory = match openat(&directory, parent.as_os_str(), flags, Mode::empty()) {
                Ok(next) => next,
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
                    return Err(anyhow!(
                        "{}: is not a directory (a link is not followed)",
                        escaped_path(&so_far)
                    ));
                }
                Err(err) => {
                    return Err(anyhow!(
                        "{}: cannot open the directory: {err}",
                        escaped_path(&so_far)
                    ));
                }
            };
            let inode = inode_of(&fstat(&directory)?);
            if self.kept_out.contains(&inode) {
                return Err(anyhow!(
                    "{}: {BELONGS_TO_THE_BACKUP}",
                    escaped_path(&so_far)
                ));
            }
            // An entry kept on a repeat restore may have been published
            // immediately before an interruption, before its name was synced.
            self.directories.remember(inode, &so_far)?;
        }
        Ok(Some(directory))
    }

    /// Write `bytes` to the file that `names` leads to from the root, as a
    /// restore of that file alone does: its staging directory is removed
    /// after.
    #[cfg(test)]
    fn write(self: &Arc<Self>, names: &[OsString], bytes: &[u8]) -> Result<Written> {
        let written = self.write_staged(names, bytes);
        if let Some((at, why)) = self.remove_stagings().into_iter().next() {
            return Err(anyhow!("{}: {why}", escaped_path(&at)));
        }
        written
    }

    /// Write `bytes` to the file that `names` leads to from the root, and
    /// leave its staging directory, as one of many writers does.
    #[cfg(test)]
    fn write_staged(self: &Arc<Self>, names: &[OsString], bytes: &[u8]) -> Result<Written> {
        use std::io::Write;

        match self.stage(names)? {
            Stage::Exists => Ok(Written::Exists),
            Stage::At(staged) => {
                (&**staged.file()).write_all(bytes)?;
                staged.publish(u64::try_from(bytes.len())?)
            }
        }
    }

    /// What has the name `name` in `directory`, if anything has: something
    /// that a file of the restore may be put in the place of, or left alone
    /// for.
    fn in_place(
        &self,
        directory: &OwnedFd,
        name: &OsStr,
        kind: FileType,
        files: &Files,
    ) -> Result<Option<rustix::fs::Stat>> {
        #[cfg(test)]
        crate::engine::testing::check_name(name)?;
        let in_place = match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Some(stat),
            Err(Errno::NOENT) => None,
            Err(err) => return Err(err.into()),
        };
        if let Some(stat) = &in_place {
            if self.overwrite && flags::blocks_name(directory.as_fd(), name, stat) {
                return Err(anyhow!(flags::BLOCKED));
            }
            self.may_take_the_place_of(stat, kind, files)?;
        }

        Ok(in_place)
    }

    /// Make a file in `directory` under a name that nothing has, to write what
    /// will be put in place under the name of a restored file. With the file,
    /// its name and what it is, which is known as a temporary file from now.
    fn create_temporary(&self, private: &Private) -> Result<(Temporary, OwnedFd)> {
        // Read as well: the content of a file that is in place is the one to
        // copy to the other files that have it.
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        // Made and made known in one step: a name that leads to it is never
        // looked at in between.
        let mut files = self.files();
        // A name can be taken, however unlikely: by another file of this
        // restore, as the filesystem compares names.
        for _ in 0..TEMPORARY_NAMES_TRIED {
            let name = self.temporary_name(self.sequence.fetch_add(1, Ordering::Relaxed));
            match openat(&private.fd, &name, flags, FILE_MODE) {
                Ok(file) => {
                    // Asked to be its owner's alone, it is that before a byte
                    // is written, or the volume keeps no modes.
                    let left =
                        |err: anyhow::Error, removed: std::result::Result<(), Errno>| match removed
                        {
                            Ok(()) => err,
                            Err(left) => anyhow!(
                                "{err} (and the temporary file {} was not removed: {left})",
                                escaped_path(Path::new(&name))
                            ),
                        };
                    let stat = match fstat(&file) {
                        Ok(stat) => stat,
                        Err(err) => {
                            return Err(anyhow!(
                                "cannot tell what was made: {err} (the temporary file {} is left)",
                                escaped_path(Path::new(&name))
                            ));
                        }
                    };
                    let inode = inode_of(&stat);
                    if !metadata::clear_inherited(file.as_fd()) {
                        let removed = remove_own(private, &name, inode);
                        return Err(left(
                            anyhow!("its inherited access ACL could not be removed"),
                            removed,
                        ));
                    }
                    if !self.wider_modes && gives_more(permissions_of(&fstat(&file)?), 0o600) {
                        let removed = remove_own(private, &name, inode);
                        return Err(left(anyhow!("{WIDER}"), removed));
                    }
                    files.staged.insert(inode);
                    return Ok((Temporary { name, inode }, file));
                }
                Err(Errno::EXIST) => {}
                Err(err) => return Err(err.into()),
            }
        }

        Err(Errno::EXIST.into())
    }

    /// Sync `file`, which is `temporary` in `from`, and put it in place as
    /// `name` in `directory`. `moved` is set once the temporary name is gone.
    #[allow(clippy::too_many_arguments)]
    fn put_in_place(
        &self,
        from: &Private,
        directory: &OwnedFd,
        file: Option<&File>,
        temporary: &Temporary,
        name: &OsStr,
        kind: FileType,
        moved: &mut bool,
    ) -> Result<Published> {
        if let Some(file) = file {
            durability::sync(file)?;
        }

        let mut files = self.files();
        let staged = statat(&from.fd, &temporary.name, AtFlags::SYMLINK_NOFOLLOW)?;
        let identity = inode_of(&staged);
        if identity != temporary.inode || FileType::from_raw_mode(staged.st_mode) != kind {
            remove_substitution(from, &temporary.name, &staged)?;
            return Err(anyhow!("the temporary file changed during the restore"));
        }

        self.in_place(directory, name, kind, &files)?;

        let outcome = if self.overwrite {
            renameat(&from.fd, &temporary.name, directory, name)?;
            *moved = true;
            Published::Renamed
        } else {
            // Fails when the name is taken, also by what appeared after the
            // name was looked at: this is what keeps what exists. The rename
            // takes the temporary name away in the same step, so a restore
            // stopped right after leaves the file with the one name it has;
            // the hard link, used where there is no such rename, leaves the
            // temporary name until it is removed.
            #[cfg(test)]
            let refused = self.rename_refused.load(Ordering::Relaxed);
            #[cfg(not(test))]
            let refused = false;
            let renamed = if refused {
                Err(Errno::NOSYS)
            } else {
                rename_new(&from.fd, &temporary.name, directory, name)
            };
            match renamed {
                Ok(()) => {
                    *moved = true;
                    Published::Renamed
                }
                Err(Errno::EXIST) => return Ok(Published::Taken),
                Err(err) if !renames_unknown(err) => {
                    return Err(anyhow!(
                        "cannot put it in place without replacing anything: {err}"
                    ));
                }
                Err(_) => {
                    match linkat(&from.fd, &temporary.name, directory, name, AtFlags::empty()) {
                        Ok(()) => Published::Linked,
                        Err(Errno::EXIST) => return Ok(Published::Taken),
                        Err(err) => {
                            return Err(anyhow!(
                                "cannot put it in place without replacing anything: {err} \
                                 (where the system or the filesystem cannot rename without \
                                 replacing, a filesystem without hard links takes a restore \
                                 only with `--overwrite`)"
                            ));
                        }
                    }
                }
            }
        };

        // The public name can change during publication. Only the private
        // stage is used for file cleanup.
        #[cfg(test)]
        run_hook(&AFTER_MOVE);
        let now = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if inode_of(&now) != temporary.inode {
            return Err(anyhow!(
                "what has its name now is not the file that was written: its directory was \
                 changed during the restore"
            ));
        }
        files.published.insert(temporary.inode);

        Ok(outcome)
    }

    /// Whether an entry of `kind` may be put where `in_place` is, with or
    /// without replacing it.
    fn may_take_the_place_of(
        &self,
        in_place: &rustix::fs::Stat,
        kind: FileType,
        files: &Files,
    ) -> Result<()> {
        let identity = inode_of(in_place);
        if files.published.contains(&identity) && !files.found.contains(&identity) {
            return Err(anyhow!(
                "another file of this restore has this name on this filesystem"
            ));
        }
        // Not a file that exists, and not one to replace: it is being written.
        if self.is_staged(files, identity)? {
            return Err(anyhow!(
                "its name is, on this filesystem, the name of a temporary file of this restore"
            ));
        }
        if self.kept_out.contains(&identity) {
            return Err(anyhow!("it {BELONGS_TO_THE_BACKUP}"));
        }
        match FileType::from_raw_mode(in_place.st_mode) {
            // Never replaced, and not something that `--overwrite` is for.
            FileType::Directory => Err(anyhow!("a directory has its name")),
            FileType::RegularFile | FileType::Symlink => Ok(()),
            // A pipe in the place of a pipe.
            in_place if in_place == kind => Ok(()),
            // A device, a pipe, a socket: left alone like anything else
            // without `overwrite`, and not replaced with it.
            _ if self.overwrite => Err(anyhow!(
                "something that is neither a file nor a link has its name, and is not replaced"
            )),
            _ => Ok(()),
        }
    }
}

/// What is said of a volume that gives what is made more access than asked.
const WIDER: &str = "the volume gives what is made here more access than asked for (a volume \
     without modes, such as FAT): mount it with a private mask (umask=077), or restore with \
     --wider-modes";

/// What is said of a directory that nothing is restored into, and of a link to
/// one, which is not replaced.
const BELONGS_TO_THE_BACKUP: &str =
    "belongs to the backup (its configuration or a destination), and nothing is restored there";

/// A temporary file: its name in the directory of the file it is for, and
/// what it is.
#[derive(Clone)]
struct Temporary {
    name: OsString,
    inode: Inode,
}

/// A staged file's names and identities, kept in the plan when its descriptors close.
pub(super) struct Parked {
    parent: Inode,
    private: Temporary,
    file: Temporary,
}

impl Parked {
    pub(super) fn identities(&self) -> [Inode; 2] {
        [self.private.inode, self.file.inode]
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(97 + self.private.name.len() + self.file.name.len());
        for (device, inode) in [self.parent, self.private.inode, self.file.inode] {
            bytes.extend(device.to_ne_bytes());
            bytes.extend(inode.to_ne_bytes());
        }
        bytes.extend(self.private.name.as_bytes());
        bytes.push(0);
        bytes.extend(self.file.name.as_bytes());
        bytes
    }

    pub(super) fn decode(mut bytes: &[u8]) -> Result<Self> {
        let mut next = || -> Result<Inode> {
            let (device, tail) = bytes
                .split_first_chunk()
                .ok_or_else(|| anyhow!("incomplete staged file identity"))?;
            let (inode, tail) = tail
                .split_first_chunk()
                .ok_or_else(|| anyhow!("incomplete staged file identity"))?;
            bytes = tail;
            Ok((i128::from_ne_bytes(*device), i128::from_ne_bytes(*inode)))
        };
        let (parent, private, file) = (next()?, next()?, next()?);
        let separator = bytes
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| anyhow!("incomplete staged file names"))?;
        let (private_name, file_name) = bytes.split_at(separator);
        let file_name = file_name.get(1..).unwrap_or_default();
        Ok(Self {
            parent,
            private: Temporary {
                inode: private,
                name: OsString::from_vec(private_name.to_vec()),
            },
            file: Temporary {
                inode: file,
                name: OsString::from_vec(file_name.to_vec()),
            },
        })
    }
}

/// A directory of the restore's own, next to the place of a link or a pipe,
/// that it is made in: its name, what it is, and the directory held open.
struct Private {
    name: OsString,
    inode: Inode,
    fd: OwnedFd,
    /// The identity of the link or pipe made in it.
    entry_inode: Mutex<Option<Inode>>,
}

/// Give `temporary` in `from` the name `name` in `directory` by a rename that
/// fails, and leaves both names as they are, when `name` is taken.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_new(
    from: &OwnedFd,
    temporary: &OsStr,
    directory: &OwnedFd,
    name: &OsStr,
) -> std::result::Result<(), Errno> {
    rustix::fs::renameat_with(
        from,
        temporary,
        directory,
        name,
        rustix::fs::RenameFlags::NOREPLACE,
    )
}

/// The system has no rename that does not replace: a hard link is used.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_new(
    _from: &OwnedFd,
    _temporary: &OsStr,
    _directory: &OwnedFd,
    _name: &OsStr,
) -> std::result::Result<(), Errno> {
    Err(Errno::NOSYS)
}

/// Whether `err`, from [`rename_new`], says that the system or the filesystem
/// does not know a rename that does not replace, rather than that it failed.
fn renames_unknown(err: Errno) -> bool {
    [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP].contains(&err)
}

fn remove_substitution(private: &Private, name: &OsStr, stat: &rustix::fs::Stat) -> Result<()> {
    let removed = if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        remove_directory(&private.fd, name, inode_of(stat))
    } else {
        remove_own(private, name, inode_of(stat))
    };
    match removed {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(anyhow!("cannot remove the substituted entry: {err}")),
    }
}

/// Remove a file in the private stage while its name still names it.
fn remove_own(private: &Private, name: &OsStr, inode: Inode) -> std::result::Result<(), Errno> {
    remove_checked(&private.fd, name, inode, AtFlags::empty())
}

/// Remove an empty directory this restore made, while its name still names it.
/// The remaining race can remove only an empty directory in a parent another user can write.
fn remove_directory(
    parent: &OwnedFd,
    name: &OsStr,
    inode: Inode,
) -> std::result::Result<(), Errno> {
    remove_checked(parent, name, inode, AtFlags::REMOVEDIR)
}

/// Remove `name` from `directory` while it is `inode`: what took the name
/// since is left (as an error that says the name is taken).
fn remove_checked(
    directory: &OwnedFd,
    name: &OsStr,
    inode: Inode,
    flags: AtFlags,
) -> std::result::Result<(), Errno> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if inode_of(&stat) == inode => unlinkat(directory, name, flags),
        Ok(_) => Err(Errno::EXIST),
        Err(err) => Err(err),
    }
}

/// Whether what `stat` tells of has what a restore gives an entry with
/// `attributes` ([`apply_extended`], [`give_attributes`]; `owner`: root restores, and
/// gives the owner and group on record): the owner on record when root
/// restores, the restorer otherwise; the group on record, unless the
/// restorer may not give it; the mode [`mode_for`] gives for the owner and
/// group it has (`mode`: not for a link, whose mode gives no access); and
/// the modification time on record to the nanosecond.
fn as_restored(stat: &rustix::fs::Stat, attributes: &Attributes, owner: bool, mode: bool) -> bool {
    let user = if owner {
        attributes.uid
    } else {
        rustix::process::geteuid().as_raw()
    };
    let group = stat.st_gid == attributes.gid || (!owner && !is_of_group(attributes.gid));
    stat.st_uid == user
        && group
        && (!mode || permissions_of(stat) == mode_for(attributes, stat.st_uid, stat.st_gid))
        && has_mtime(stat, attributes)
}

fn has_mtime(stat: &rustix::fs::Stat, attributes: &Attributes) -> bool {
    // The types of the stat fields differ from one system to the other.
    (i128::from(stat.st_mtime), i128::from(stat.st_mtime_nsec))
        == (
            i128::from(attributes.mtime_sec),
            i128::from(attributes.mtime_nsec),
        )
}

/// Whether the directory that `stat` tells of, which was there, is the
/// restorer's own, to be used and settled as one the restore made: the
/// restorer's; for root, the owner's on record or root's.
fn is_own(stat: &rustix::fs::Stat, attributes: &Attributes) -> bool {
    let me = rustix::process::geteuid();
    if me.is_root() {
        stat.st_uid == attributes.uid || stat.st_uid == me.as_raw()
    } else {
        stat.st_uid == me.as_raw()
    }
}

/// Whether `name` is one [`Output::temporary_name`] makes, or a directory a
/// restore makes its files in: the prefix, 32 hexadecimal digits, a
/// number, and `.tmp`.
fn is_temporary_name(name: &OsStr) -> bool {
    let Some(rest) = name.as_bytes().strip_prefix(TEMPORARY_PREFIX.as_bytes()) else {
        return false;
    };
    let (nonce, rest) = rest.split_at(rest.len().min(32));
    let Some(number) = rest
        .strip_prefix(b".")
        .and_then(|rest| rest.strip_suffix(b".tmp"))
    else {
        return false;
    };
    nonce.len() == 32
        && nonce
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        && !number.is_empty()
        && number.iter().all(u8::is_ascii_digit)
}

/// The permission bits of `stat` (a `mode_t` is 32 bits on Linux, 16 on
/// macOS and FreeBSD).
#[allow(clippy::useless_conversion)]
pub(super) fn permissions_of(stat: &rustix::fs::Stat) -> u32 {
    u32::from(stat.st_mode) & 0o7777
}

/// The permission bits `mode` as the system takes them.
#[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
fn as_mode(mode: u32) -> Mode {
    Mode::from_bits_truncate(rustix::fs::RawMode::try_from(mode & 0o7777).unwrap_or_default())
}

/// Whether the mode `now` gives anyone but the owner something `wanted`
/// does not: a permission, or the protection of the sticky bit.
fn gives_more(now: u32, wanted: u32) -> bool {
    now & 0o077 & !wanted != 0 || (wanted & 0o1000 != 0 && now & 0o1000 == 0 && now & 0o022 != 0)
}

fn directory_filling_mode(now: u32, recorded: u32, root: bool) -> u32 {
    let mut mode = now & (recorded | 0o7700);
    if mode & 0o022 != 0 {
        mode |= recorded & 0o1000;
    }
    if !root {
        mode |= 0o700;
    }
    mode
}

fn check_staging_acl(fd: BorrowedFd<'_>) -> Result<()> {
    if cfg!(target_os = "macos")
        && let Some((kind, value)) = metadata::whole_access(fd)?
        && (Acl {
            kind,
            value: &value,
        })
        .blocks_staging()
        // It may deny somebody else, or allow the restorer first.
        && !crate::utils::attributes::restore::may_change_children(fd)
    {
        return Err(anyhow!(
            "Remove the macOS ACL denial of adding entries or deleting children before restoring here."
        ));
    }
    Ok(())
}

fn has_nfs4_acl(fd: BorrowedFd<'_>) -> Result<bool> {
    Ok(metadata::whole_access(fd)?.is_some_and(|(kind, _)| kind == NFS4_ACL))
}

fn directory_too_wide(now: u32, recorded: u32, acl: bool, selected: bool) -> anyhow::Error {
    let remedy = if selected {
        "--overwrite gives it its own"
    } else {
        "a restore of the directory itself with --overwrite gives it its own"
    };
    let cause = if acl { "its access ACL " } else { "" };
    anyhow!(
        "it exists, and {cause}gives others more than on record (mode {now:04o}, on record \
         {recorded:04o}), so nothing is restored into it; {remedy}"
    )
}

fn private_directory(directory: &OwnedFd, stat: &rustix::fs::Stat) -> Result<()> {
    let mode = permissions_of(stat);
    if mode & !0o700 != 0 {
        rustix::fs::fchmod(directory, as_mode(mode & 0o700))?;
        anyhow::ensure!(
            permissions_of(&fstat(directory)?) & !0o700 == 0,
            "the directory kept a wider mode"
        );
    }
    Ok(())
}

/// The name of a link or a pipe in its [`Private`] directory.
const PRIVATE_ENTRY: &str = "entry";

/// What became of the place of a file that was to be staged.
pub(super) enum Stage {
    /// Its temporary file, to fill.
    At(Staged),
    /// Something has the name of the file, and is left alone.
    Exists,
}

/// The temporary file of a file that is being restored: empty when it is
/// made, filled by whoever has it, and put in place by [`Staged::publish`].
/// One that is let go without that is removed.
pub(super) struct Staged {
    output: Arc<Output>,
    /// The directory of the file.
    directory: OwnedFd,
    /// Where its temporary file is, in that directory.
    staging: Arc<Staging>,
    /// The path of that directory below the root, for what is said of it.
    so_far: PathBuf,
    /// The name of the file.
    name: OsString,
    temporary: Temporary,
    file: Arc<OpenFile>,
    /// The temporary name is dealt with: gone, or told that it is not.
    settled: bool,
}

impl Origin {
    /// The device the file is on: a link to it is made on that one alone.
    pub(super) fn device(&self) -> i128 {
        self.inode.0
    }

    pub(super) fn finish_flags(
        &self,
        flags: &Flags,
        path: &Path,
        wanted: crate::utils::file_flags::Observation,
        links: Option<u64>,
    ) {
        let named = statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|stat| inode_of(&stat) == self.inode);
        flags.give_file(path, self.held.as_fd(), wanted, links.filter(|_| named));
    }
}

impl Existing {
    /// What it is: its device and its number there.
    pub(super) fn inode(&self) -> Inode {
        self.inode
    }

    /// The file, to read it.
    pub(super) fn file(&self) -> &File {
        &self.file
    }

    /// The file, to give another name: held open, as one this restore
    /// put in place is.
    ///
    /// # Errors
    /// Returns an error if it or its directory cannot be held open again.
    pub(super) fn origin(&self) -> io::Result<Origin> {
        Ok(Origin {
            directory: self.directory.try_clone()?,
            name: self.name.clone(),
            inode: self.inode,
            held: self.file.try_clone()?,
        })
    }

    /// Whether it has the attributes a restore gives a file with
    /// `attributes` (`owner`: root restores), see [`as_restored`].
    pub(super) fn as_restored(&self, attributes: &Attributes, owner: bool) -> bool {
        as_restored(&self.stat, attributes, owner, true)
    }

    pub(super) fn compare_metadata(
        &self,
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
    ) -> (bool, Problems) {
        let (mode, problems) = metadata.compare(&self.file, attributes, &self.stat, false);
        let same = match mode {
            Some(mode) => {
                permissions_of(&self.stat) == mode
                    && as_restored(&self.stat, attributes, owner, false)
            }
            None => self.as_restored(attributes, owner),
        };
        (same, problems)
    }

    /// Replay only attribute writes on a disposable file on this volume.
    /// Nothing is set on the inode that was found.
    pub(super) fn probe_plain(
        &self,
        output: &Arc<Output>,
        place: &[OsString],
        metadata: &Metadata,
    ) -> Result<bool> {
        let Some((_, parents)) = place.split_last() else {
            return Ok(false);
        };
        let so_far: PathBuf = parents.iter().collect();
        let directory = self.directory.try_clone()?;
        let (staging, temporary, file) = output.staged_in(&directory, &so_far)?;
        let matches = fstat(&file).is_ok_and(|stat| inode_of(&stat).0 == self.inode.0)
            && metadata.probe_plain(self.file.as_fd(), file.as_fd());
        output
            .staged(directory, self.name.clone(), staging, temporary, file)
            .discard()?;
        Ok(matches)
    }

    /// How many names it has.
    pub(super) fn links(&self) -> i128 {
        i128::from(self.stat.st_nlink)
    }

    /// What it has of `attributes`, as a restore tells what it gave.
    pub(super) fn given(&self, attributes: &Attributes) -> Given {
        let mode = mode_for(attributes, self.stat.st_uid, self.stat.st_gid);
        given(&self.stat, mode, (attributes.uid, attributes.gid))
    }

    /// Whether its name still leads to it.
    fn still_in_place(&self) -> Result<bool> {
        match statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(inode_of(&stat) == self.inode),
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
}

impl Staged {
    pub(super) fn parked(&self) -> Parked {
        Parked {
            parent: self.staging.at,
            private: Temporary {
                name: self.staging.private.name.clone(),
                inode: self.staging.private.inode,
            },
            file: self.temporary.clone(),
        }
    }

    /// Close the descriptors, leaving the private directory and file for the plan.
    pub(super) fn park(mut self) {
        debug_assert!(!self.staging.shared);
        self.settled = true;
        self.file.staging_use.remove.store(false, Ordering::Relaxed);
    }

    /// The file, to give another name once it is in place.
    ///
    /// # Errors
    /// Returns an error if its directory cannot be held open again.
    pub(super) fn origin(&self) -> io::Result<Origin> {
        Ok(Origin {
            directory: self.directory.try_clone()?,
            name: self.name.clone(),
            inode: self.temporary.inode,
            held: self.file.try_clone()?,
        })
    }

    /// The temporary file, to write the content to and to read it again. It
    /// stays what was written also after the file is in place or removed.
    pub(super) fn file(&self) -> Arc<OpenFile> {
        self.file.clone()
    }

    /// Give the file its `attributes` (`owner`: its owner and group as well),
    /// once it has its content: before it is put in place, so it never has
    /// its name without them. With what it was given of them (see
    /// [`apply_extended`]).
    ///
    /// # Errors
    /// Returns an error if the file does not take them.
    pub(super) fn apply_metadata(
        &self,
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
    ) -> Result<(Given, Problems)> {
        let (applied, mut problems, _, _) =
            apply_extended(&self.file, attributes, owner, metadata, None, false)?;
        if let Given::Wider(taken) = applied
            && !self.output.wider_modes
        {
            return Err(anyhow!(
                "it took a wider mode ({:04o}) than it was given: {WIDER}",
                taken.mode
            ));
        }
        metadata.protected(&self.file, attributes, owner, false, &mut problems)?;
        Ok((applied, problems))
    }

    pub(super) fn publish_metadata(
        self,
        len: u64,
        attributes: &Attributes,
        owner: bool,
        metadata: &Metadata,
    ) -> Result<(Written, Given, Problems, bool)> {
        let mut applied = match self.apply_metadata(attributes, owner, metadata) {
            Ok(applied) => applied,
            Err(err) => {
                return Err(match self.discard() {
                    Ok(()) => err,
                    Err(left) => anyhow!("{err:#} (and {left:#})"),
                });
            }
        };
        let (written, cleared) =
            self.publish_with(len, Some((attributes, metadata)), &mut applied)?;
        Ok((written, applied.0, applied.1, cleared))
    }

    /// Put the file in place: it has its content, `len` bytes of it.
    ///
    /// # Errors
    /// Returns an error if the file cannot be synced or put in place, if
    /// something that is not replaced has its name, or if its temporary file
    /// could not be removed.
    #[cfg(test)]
    pub(super) fn publish(self, len: u64) -> Result<Written> {
        self.publish_with(len, None, &mut (Given::Whole, Problems::default()))
            .map(|(written, _)| written)
    }

    fn publish_with(
        mut self,
        len: u64,
        access: Option<(&Attributes, &Metadata)>,
        applied: &mut (Given, Problems),
    ) -> Result<(Written, bool)> {
        let late = access.is_some_and(|(_, metadata)| metadata.late_file_acl());
        let mut moved = false;
        let mut placed = self.place(&mut moved);
        // An NFS server can refuse publication with the list in place. Only
        // retry if the staged inode still has just its private name.
        if !moved
            && placed.is_err()
            && let Some((wanted, metadata)) = access
            && metadata.uses_whole()
            && self.only_private_name()
            && has_nfs4_acl(self.file.as_fd()).unwrap_or(false)
        {
            metadata.drop_protected(&self.file, wanted, &mut applied.1)?;
            placed = match self.private_fallback(wanted, applied) {
                Ok(()) => self.place(&mut moved),
                Err(err) => placed.context(err),
            };
        }
        // After a link, giving a delete denial before removing the temporary
        // name would prevent its removal.
        if let Err(err) = self.remove_temporary(moved) {
            let left = escaped_path(&self.temporary_path());
            let Err(cause) = placed else {
                // The file is in place: what is left of it is told apart.
                self.output
                    .left_behind
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((
                        self.so_far.clone(),
                        format!("the temporary file {left} was not removed: {err}"),
                    ));
                let written = match placed? {
                    Published::Linked | Published::Renamed => {
                        if late {
                            applied.1.note_private();
                        }
                        Written::Restored(len)
                    }
                    Published::Taken => Written::Exists,
                };
                return Ok((written, false));
            };
            return Err(anyhow!("{cause} (and {left} was not removed: {err})"));
        }
        match placed? {
            Published::Linked | Published::Renamed => {
                if let Some((wanted, metadata)) = access.filter(|_| late) {
                    self.finish_late_access(wanted, metadata, applied)?;
                }
                Ok((Written::Restored(len), true))
            }
            Published::Taken => Ok((Written::Exists, true)),
        }
    }

    fn place(&self, moved: &mut bool) -> Result<Published> {
        self.output.put_in_place(
            &self.staging.private,
            &self.directory,
            Some(&self.file),
            &self.temporary,
            &self.name,
            FileType::RegularFile,
            moved,
        )
    }

    fn only_private_name(&self) -> bool {
        fstat(self.file.as_fd()).is_ok_and(|stat| stat.st_nlink == 1)
            && statat(
                &self.staging.private.fd,
                &self.temporary.name,
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .is_ok_and(|stat| inode_of(&stat) == self.temporary.inode)
    }

    fn private_fallback(&self, wanted: &Attributes, applied: &mut (Given, Problems)) -> Result<()> {
        let mode = Metadata::close_whole(&self.file, wanted)?;
        applied.0 = given(&fstat(self.file.as_fd())?, mode, (wanted.uid, wanted.gid));
        applied.1.note_private();
        Ok(())
    }

    fn finish_late_access(
        &self,
        wanted: &Attributes,
        metadata: &Metadata,
        applied: &mut (Given, Problems),
    ) -> Result<()> {
        let mode = metadata.finish_whole(&self.file, wanted, &mut applied.1, false)?;
        applied.0 = given(&fstat(self.file.as_fd())?, mode, (wanted.uid, wanted.gid));
        Ok(durability::sync(self.file.as_fd())?)
    }

    /// Remove the temporary file: what was written to it is not restored.
    ///
    /// # Errors
    /// Returns an error, which says where the file is, if it could not be
    /// removed.
    pub(super) fn discard(mut self) -> Result<()> {
        self.remove_temporary(false).map_err(|err| {
            let left = escaped_path(&self.temporary_path());
            anyhow!("its temporary file {left} was not removed: {err}")
        })
    }

    /// Take the temporary name away, unless it was `moved` to be the name of
    /// the file. Removed and forgotten in one step: until then, no other
    /// temporary file can be made, and so none that would be the same file
    /// number.
    fn remove_temporary(&mut self, moved: bool) -> std::result::Result<(), Errno> {
        self.settled = true;
        let mut files = self.output.files();
        // Still there: the link left it, or a step before the move failed, or
        // the move was onto another name of the same file, which leaves it.
        let removed = match remove_own(
            &self.staging.private,
            &self.temporary.name,
            self.temporary.inode,
        ) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::EXIST) if moved => Ok(()),
            Err(err) => Err(err),
        };
        // A file left behind is still reserved after the plan is closed.
        if removed.is_ok() {
            files.staged.remove(&self.temporary.inode);
        } else {
            files.staged.insert(self.temporary.inode);
        }
        removed
    }
}

impl Staged {
    /// Where its temporary file is below the root.
    fn temporary_path(&self) -> PathBuf {
        self.so_far
            .join(&self.staging.private.name)
            .join(&self.temporary.name)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Stopped by a test as a kill would: the temporary file stays.
        #[cfg(test)]
        if self.output.killed() {
            return;
        }
        if !self.settled {
            // Nothing is left to tell: what could not be removed stays known
            // as a temporary file.
            let _ = self.remove_temporary(false);
        }
    }
}

/// How a file got its name, or did not.
enum Published {
    /// By a link: the temporary file is still there.
    Linked,
    /// By a rename (one that replaces with `overwrite`, one that does not
    /// without it): the temporary name is gone, the file has its name.
    Renamed,
    /// The name is taken, and nothing was put there.
    Taken,
}

/// Whether `a` and `b` may be one name to a volume that does not tell some
/// names apart: byte for byte, or, as text, once each is taken as such a
/// volume may take it (see [`as_one_name`]). It errs on the side of "one".
pub(super) fn may_be_one_name(a: &OsStr, b: &OsStr) -> bool {
    if a == b {
        return true;
    }
    match (a.to_str(), b.to_str()) {
        (Some(a), Some(b)) => as_one_name(a) == as_one_name(b),
        _ => false,
    }
}

/// Whether `name` may take the place of `kept`, a name kept free in the same
/// directory. When `kept` is not ASCII, the rules a volume compares names by
/// differ from one filesystem to another, beyond what [`as_one_name`] knows,
/// so every name that ends as the ASCII part at its end does (`.db-wal`) is
/// taken for it; a name of ASCII alone is one only with what
/// [`may_be_one_name`] says it is (no letter of another script folds into
/// one of ASCII but those it knows).
fn may_take(kept: &OsStr, name: &OsStr) -> bool {
    if may_be_one_name(kept, name) {
        return true;
    }
    let kept = kept.as_bytes();
    if kept.is_ascii() {
        return false;
    }
    let tail = kept
        .iter()
        .rposition(|byte| !byte.is_ascii())
        .and_then(|at| kept.get(at + 1..))
        .unwrap_or_default();
    if tail.is_empty() {
        return false;
    }
    let name = name.as_bytes();
    match (std::str::from_utf8(tail), std::str::from_utf8(name)) {
        (Ok(tail), Ok(name)) => as_one_name(name).ends_with(&as_one_name(tail)),
        _ => name
            .len()
            .checked_sub(tail.len())
            .and_then(|at| name.get(at..))
            .is_some_and(|end| end.eq_ignore_ascii_case(tail)),
    }
}

/// `name` as a volume that ignores case, Unicode normalization, or
/// characters that are not seen (APFS, HFS+, a casefolded ext4) may take
/// it: decomposed (NFD), without the default ignorable code points, and with
/// every letter in one case, both ways and twice, for the letters that have a
/// form in one case only (the Kelvin sign, the long s, the sharp s), then
/// decomposed again. Letter by letter: a final sigma is a sigma.
fn as_one_name(name: &str) -> String {
    let folded: String = name
        .nfd()
        .filter(|character| !is_default_ignorable(*character))
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    folded.nfd().collect()
}

/// Whether `character` is a default ignorable code point of Unicode
/// (`Default_Ignorable_Code_Point`): one a volume may skip in a name.
fn is_default_ignorable(character: char) -> bool {
    const IGNORABLE: [(u32, u32); 17] = [
        (0x00AD, 0x00AD),
        (0x034F, 0x034F),
        (0x061C, 0x061C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1_BCA0, 0x1_BCA3),
        (0x1_D173, 0x1_D17A),
        (0xE_0000, 0xE_0FFF),
    ];
    let code = u32::from(character);
    IGNORABLE
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&code))
}

/// Whether a file or a directory may have `name` in `directory`: not one of
/// `kept_free` (a directory, by what it is, and a name there), under any
/// spelling a volume may take for it (see [`may_be_one_name`]).
fn may_have_name(kept_free: &[(Inode, OsString)], directory: &OwnedFd, name: &OsStr) -> Result<()> {
    if kept_free.is_empty() {
        return Ok(());
    }
    keep_name_free(kept_free, inode_of(&fstat(directory)?), name)
}

fn keep_name_free(kept_free: &[(Inode, OsString)], here: Inode, name: &OsStr) -> Result<()> {
    let taken = kept_free
        .iter()
        .any(|(there, kept)| *there == here && may_take(kept, name));
    if taken {
        return Err(anyhow!(
            "its name may be, to the volume, one the catalog of the backup needs next to it"
        ));
    }
    Ok(())
}

pub(super) fn inode_of(stat: &rustix::fs::Stat) -> Inode {
    (i128::from(stat.st_dev), i128::from(stat.st_ino))
}

/// Open the directory `root`, and make the directories of its path that are
/// missing. The part of the path that exists is taken as the system resolves
/// it, links and all; what is made is made below that, one directory at a time.
fn open_root(
    root: &Path,
    kept_out: &HashSet<Inode>,
    kept_free: &[(Inode, OsString)],
    wider_modes: bool,
    changed: &mut Vec<(PathBuf, OwnedFd)>,
) -> Result<(OwnedFd, bool)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;

    let mut existing = root;
    let mut missing = Vec::new();
    let (mut directory, mut syncable) = loop {
        match open(existing, flags, Mode::empty()) {
            Ok(directory) => break (directory, true),
            Err(Errno::ACCESS | Errno::PERM) if !missing.is_empty() => {
                let search = flags | crate::engine::walk::search_only();
                let directory = open(existing, search, Mode::empty())
                    .with_context(|| format!("Cannot open parent {}", escaped_path(existing)))?;
                break (directory, false);
            }
            Err(Errno::NOENT) => {
                let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                    return Err(anyhow!("{} does not exist", escaped_path(existing)));
                };
                missing.push(name);
                existing = parent;
            }
            Err(err) => return Err(anyhow!("cannot open {}: {err}", escaped_path(existing))),
        }
    };

    // Before anything is made: where the root is, or will be, is inside
    // whatever this directory is inside.
    if is_inside(&directory, kept_out)? {
        return Err(anyhow!("it {BELONGS_TO_THE_BACKUP}"));
    }
    // Whether the root itself was made here: the last one made.
    let mut root_made = false;
    let mut parent = existing.to_path_buf();
    for name in missing.iter().rev() {
        let next = may_have_name(kept_free, &directory, name)
            .and_then(|()| open_directory(&directory, name))
            .and_then(|(made_directory, made)| {
                let stat = fstat(&made_directory)?;
                let inode = inode_of(&stat);
                if kept_out.contains(&inode) {
                    return Err(anyhow!("{BELONGS_TO_THE_BACKUP}"));
                }
                if made && !metadata::clear_inherited(made_directory.as_fd()) {
                    return Err(unremoved_acl(&directory, name, inode));
                }
                if made
                    && !wider_modes
                    && gives_more(permissions_of(&fstat(&made_directory)?), 0o700)
                {
                    // Nothing is left of a restore that does not begin.
                    return Err(match remove_directory(&directory, name, inode) {
                        Ok(()) => anyhow!("{WIDER}"),
                        Err(err) => anyhow!("{WIDER} (and it was not removed: {err})"),
                    });
                }
                root_made = made;
                Ok(made_directory)
            })
            .map_err(|err| anyhow!("{}: {err}", escaped_path(Path::new(name))))?;
        if root_made && syncable {
            changed.push((parent.clone(), directory));
        }
        directory = next;
        syncable = true;
        parent.push(name);
    }

    if !root_made && let Some(parent) = root.parent() {
        match open(parent, flags, Mode::empty()) {
            Ok(directory) => changed.push((parent.to_path_buf(), directory)),
            Err(Errno::ACCESS | Errno::PERM) => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Cannot open parent {} to sync it", escaped_path(parent))
                });
            }
        }
    }
    Ok((directory, root_made))
}

/// Whether `directory` is one of `kept_out`, or is below one.
fn is_inside(directory: &OwnedFd, kept_out: &HashSet<Inode>) -> Result<bool> {
    if kept_out.is_empty() {
        return Ok(false);
    }

    let mut identity = inode_of(&fstat(directory)?);
    // By `..`, `../..` and so on from a directory that is held open, which
    // asks for nothing but the right to pass through the directories above.
    let mut from = directory.try_clone()?;
    let mut above = PathBuf::new();
    for level in 1..=LEVELS_ABOVE {
        if kept_out.contains(&identity) {
            return Ok(true);
        }
        above.push("..");
        let parent = inode_of(&statat(&from, &above, AtFlags::empty())?);
        // The top is its own parent.
        if parent == identity {
            return Ok(false);
        }
        identity = parent;
        // Before the path gets longer than a path may be.
        if level % LEVELS_AT_ONCE == 0 {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            from = openat(&from, &above, flags, Mode::empty())?;
            above = PathBuf::new();
        }
    }

    Err(anyhow!("the directory is too deep to tell where it is"))
}

/// Open the directory `name` in `parent`, and make it if nothing has the name.
/// A link is not followed: what is there has to be a directory itself.
/// Whether it was made here.
fn open_directory(parent: &OwnedFd, name: &OsStr) -> Result<(OwnedFd, bool)> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut made = false;
    // Twice: a directory that is missing is made and then opened. Another
    // restore may make it at the same moment.
    for _ in 0..2 {
        match openat(parent, name, flags, Mode::empty()) {
            Ok(directory) => return Ok((directory, made)),
            Err(Errno::NOENT) => match mkdirat(parent, name, DIRECTORY_MODE) {
                Ok(()) => made = true,
                Err(Errno::EXIST) => {}
                Err(err) => return Err(anyhow!("cannot create the directory: {err}")),
            },
            // What a system answers for a link, or for a file.
            Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
                return Err(anyhow!("is not a directory (a link is not followed)"));
            }
            Err(err) => {
                return Err(anyhow!(
                    "cannot open the directory: {err}{}",
                    unreadable(err)
                ));
            }
        }
    }

    Err(anyhow!("the directory was removed while it was opened"))
}

fn unremoved_acl(parent: &OwnedFd, name: &OsStr, inode: Inode) -> anyhow::Error {
    let left = match remove_directory(parent, name, inode) {
        Ok(()) => String::new(),
        Err(err) => format!(" (and the directory was not removed: {err})"),
    };
    anyhow!("cannot confirm removal of an inherited ACL{left}")
}

/// Give the file or directory open as `file` its `attributes`: its owner
/// and group first (a change of owner takes the set-id bits away), then its
/// mode, then its modification time (its access time is left as it is).
/// With what it was given of them.
///
/// With `owner` (root), the owner and group on record; without, the group
/// on record where the restorer is one of it. Neither is an error when the
/// system refuses: the mode is then given for whom it really is the file of
/// ([`mode_for`]), and the entry is told as not its recorded owner's.
fn apply(file: &File, attributes: &Attributes, owner: bool) -> Result<Given> {
    Ok(apply_extended(file, attributes, owner, &Metadata::default(), None, false)?.0)
}

fn settle_kept_whole_directory(
    file: &File,
    stat: &rustix::fs::Stat,
    attributes: &Attributes,
    metadata: &Metadata,
    acl: Acl<'_>,
    before: TakenDirectory,
    owner: bool,
) -> Result<(Settled, Problems)> {
    let same = metadata.recorded_whole(acl, attributes, stat);
    let now = permissions_of(stat);
    let wanted = mode_for(attributes, stat.st_uid, stat.st_gid);
    if !same && !acl.deny_only() || acl.kind == NFS4_ACL && now != wanted {
        return Ok((
            Settled::Differs,
            metadata.compare(file, attributes, stat, true).1,
        ));
    }
    let mode = if same {
        wanted
    } else {
        metadata.mode_without_acl(
            file.as_fd(),
            attributes,
            stat,
            wanted & (before.mode | 0o7700),
        )
    };
    let (mut problems, added) = metadata.fill_plain(file.as_fd())?;
    if !same {
        problems.note_different_acl();
    }
    if now != mode {
        // Only macOS reaches this chmod. NFSv4 mode changes can rewrite the ACL.
        set_mode(file, mode)?;
    }
    if !has_mtime(stat, attributes) {
        give_time(file, attributes)?;
    }
    let stat = fstat(file)?;
    let applied = given(&stat, mode, (attributes.uid, attributes.gid));
    if let Given::Wider(taken) = applied {
        return Err(directory_too_wide(taken.mode, mode, false, true));
    }
    let protected = metadata.protected(file, attributes, owner, true, &mut problems)?;
    Ok((
        Settled::Found {
            given: applied,
            changed: !before.had_owner_and_time || before.mode != mode || added || protected,
        },
        problems,
    ))
}

fn apply_extended(
    file: &File,
    attributes: &Attributes,
    owner: bool,
    metadata: &Metadata,
    directory: Option<DirectoryWrite>,
    withhold_whole: bool,
) -> Result<(Given, Problems, u32, bool)> {
    let preserve = matches!(directory, Some(DirectoryWrite::Fill(_)));
    let whole = metadata.uses_whole() && (!preserve || metadata::without_acl(file));
    let closed = Attributes {
        mode: (attributes.mode & 0o7000) | if directory.is_some() { 0o700 } else { 0o600 },
        ..*attributes
    };
    if whole {
        Metadata::close_whole(file, &closed)?;
    }
    let (mut problems, mut added) = if preserve && whole {
        metadata.fill_plain(file.as_fd())?
    } else if preserve {
        (Problems::default(), false)
    } else {
        (
            metadata.write_plain(
                file.as_fd(),
                matches!(directory, Some(DirectoryWrite::Replace)),
            )?,
            false,
        )
    };
    let mut stat = fstat(file)?;
    let time_already = as_restored(&stat, attributes, owner, false);
    let wanted = (attributes.uid, attributes.gid);
    #[cfg(all(test, target_os = "linux"))]
    let force_chown = FORCE_STAGE_CHOWN.with(|force| force.replace(false));
    #[cfg(not(all(test, target_os = "linux")))]
    let force_chown = false;
    if (stat.st_uid, stat.st_gid) != wanted || force_chown {
        // An ACL may let in a new owning group that an entry of it kept out:
        // closed until it is settled.
        if directory.is_some() && !metadata::without_acl(file) {
            set_mode(file, permissions_of(&stat) & 0o700)?;
        }
        let uid = owner.then(|| rustix::fs::Uid::from_raw(attributes.uid));
        // Not given (not allowed, or not kept by the volume), the entry
        // keeps the owner it has, and its mode is narrowed for that one.
        match rustix::fs::fchown(file, uid, Some(rustix::fs::Gid::from_raw(attributes.gid))) {
            Ok(()) => stat = fstat(file)?,
            Err(err) if is_owner_not_given(err) => {}
            Err(err) => return Err(anyhow!("cannot give it its owner: {err}")),
        }
    }
    if directory.is_some() && !preserve {
        metadata.write_default(file.as_fd(), &mut problems)?;
    }
    if whole {
        // chown can clear the recorded special bits. Restore only the ones
        // that belong to the owner and group we could actually give.
        let private = Metadata::close_whole(file, &closed)?;
        give_time(file, attributes)?;
        let mode = if directory.is_none() && metadata.late_file_acl() {
            private
        } else {
            metadata.finish_whole(file, attributes, &mut problems, withhold_whole)?
        };
        return Ok((given(&fstat(file)?, mode, wanted), problems, mode, added));
    }
    let mode = if FileType::from_raw_mode(stat.st_mode) == FileType::Fifo
        || (directory.is_some() && metadata.uncaptured())
    {
        let mode = mode_for(attributes, stat.st_uid, stat.st_gid);
        set_mode(file, mode)?;
        mode
    } else if let Some(DirectoryWrite::Fill(found)) = directory {
        let (mode, notes, changed) =
            metadata.fill_directory(file, attributes, &stat, found.mode, found.had_access)?;
        problems = notes;
        added = changed;
        mode
    } else {
        metadata.set_access(file, attributes, &stat, &mut problems)?
    };
    let applied = given(&fstat(file)?, mode, wanted);
    if !preserve || !time_already {
        give_time(file, attributes)?;
    }
    Ok((applied, problems, mode, added))
}

fn give_time(file: &File, attributes: &Attributes) -> Result<()> {
    file.set_times(std::fs::FileTimes::new().set_modified(modified(attributes)?))
        .map_err(|err| anyhow!("cannot give it its modification time: {err}"))
}

/// The mode an entry with `attributes` takes when it is the file of `uid`
/// and `gid`: the one on record when they are the owner and group on
/// record. Otherwise nobody gains access: those of the recorded group (or
/// the recorded owner) that are now among the others are given no more than
/// they had, and so are those of the group it has now, which were among the
/// others. The set-user-id bit is given only to the recorded owner, the
/// set-group-id bit only to the recorded group.
pub(super) fn mode_for(attributes: &Attributes, uid: u32, gid: u32) -> u32 {
    let mode = attributes.mode & 0o7777;
    let (mut special, owner, mut group, mut others) = (
        mode & 0o7000,
        (mode >> 6) & 0o7,
        (mode >> 3) & 0o7,
        mode & 0o7,
    );
    if uid != attributes.uid {
        special &= !0o4000;
        group &= owner;
        others &= owner;
    }
    if gid != attributes.gid {
        special &= !0o2000;
        let both = group & others;
        (group, others) = (both, both);
    }
    special | (owner << 6) | (group << 3) | others
}

/// Whether `err`, from giving an entry an owner or a group, means that it
/// was not given (not allowed, or not kept by the volume: sshfs and FUSE
/// answer in their own words), not that something failed.
fn is_owner_not_given(err: Errno) -> bool {
    [
        Errno::PERM,
        Errno::INVAL,
        Errno::ACCESS,
        Errno::NOSYS,
        Errno::NOTSUP,
        Errno::OPNOTSUPP,
    ]
    .contains(&err)
}

/// Whether `err`, from giving a mode with set-id or sticky bits, is a
/// refusal of one of them (EFTYPE: the sticky bit of a file on FreeBSD).
fn is_bit_refused(err: Errno) -> bool {
    #[cfg(any(target_os = "freebsd", target_vendor = "apple"))]
    if err == Errno::FTYPE {
        return true;
    }
    err == Errno::PERM || err == Errno::INVAL
}

/// The modes to ask for, in turn, when `mode` is refused: with fewer of its
/// set-id and sticky bits each time, as many kept as can be (the sticky bit
/// first, then the set-group-id bit), its other bits always.
fn modes_to_try(mode: u32) -> Vec<u32> {
    let bits = [0o1000, 0o2000, 0o4000];
    let mut kept: Vec<u32> = (0..8u32)
        .map(|choice| {
            bits.iter()
                .enumerate()
                .filter(|&(at, _)| choice & (1 << at) != 0)
                .fold(0, |kept, (_, bit)| kept | bit)
        })
        .filter(|kept| kept & !mode == 0)
        .collect();
    kept.sort_by_key(|kept| {
        (
            std::cmp::Reverse(kept.count_ones()),
            std::cmp::Reverse(kept & 0o1000),
            std::cmp::Reverse(kept & 0o2000),
        )
    });
    kept.dedup();
    kept.into_iter().map(|kept| (mode & 0o777) | kept).collect()
}

/// Give `file` its `mode`, or as much of it as the system lets the restorer
/// give: one that refuses a set-id or sticky bit (a set-group-id bit for a
/// group the restorer is not one of, the sticky bit of a file on FreeBSD)
/// is asked again with fewer of those bits ([`modes_to_try`]). What it
/// took is read from the file after ([`given`]): Linux takes the
/// set-group-id bit away without an error, and a volume without modes keeps
/// its own.
pub(super) fn set_mode(file: &File, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if mode & 0o7000 == 0 {
        return file
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|err| anyhow!("cannot give it its mode: {err}"));
    }
    let mut refused = None;
    for given in modes_to_try(mode) {
        match file.set_permissions(std::fs::Permissions::from_mode(given)) {
            Ok(()) => return Ok(()),
            Err(err) if Errno::from_io_error(&err).is_some_and(is_bit_refused) => {
                refused = Some(err);
            }
            Err(err) => return Err(anyhow!("cannot give it its mode: {err}")),
        }
    }
    Err(match refused {
        Some(err) => anyhow!("cannot give it its mode: {err}"),
        None => anyhow!("cannot give it its mode"),
    })
}

/// Whether what `stat` tells of, `name` in `directory`, is `special` as a
/// restore would have made it there, found without changing it: a link with
/// the bytes on record (read from the link that was looked at), or a pipe,
/// each with the owner, the time and (a pipe) the mode a restore gives
/// ([`as_restored`]). A pipe is not opened. With what it has of the
/// attributes on record, as a restore tells it.
fn already_made(
    directory: &OwnedFd,
    name: &OsStr,
    stat: &rustix::fs::Stat,
    special: &Special,
    attributes: &Attributes,
    owner: bool,
) -> Result<(Made, Given)> {
    let link = matches!(special, Special::Symlink(_));
    let now = match (special, FileType::from_raw_mode(stat.st_mode)) {
        (Special::Symlink(target), FileType::Symlink) => {
            let held = rustix::fs::readlinkat(directory, name, Vec::new())?;
            #[cfg(test)]
            run_hook(&AFTER_READ_LINK);
            // The bytes read are those of the link that was looked at: it
            // is still that link by its number, and, as another link made
            // in its place can be given the number of the one removed,
            // read again after that look it still holds those bytes.
            let after = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let recorded = target.as_os_str().as_bytes();
            let still = rustix::fs::readlinkat(directory, name, Vec::new())
                .is_ok_and(|again| again.as_bytes() == recorded);
            (inode_of(&after) == inode_of(stat) && held.as_bytes() == recorded && still)
                .then_some(after)
        }
        (Special::Fifo, FileType::Fifo) => Some(*stat),
        _ => None,
    };
    let Some(now) = now.filter(|now| as_restored(now, attributes, owner, !link)) else {
        return Ok((Made::Exists, Given::Whole));
    };
    let (mode, wanted) = (
        mode_for(attributes, now.st_uid, now.st_gid),
        (attributes.uid, attributes.gid),
    );
    let given = if link {
        link_given(&now, mode, wanted)
    } else {
        given(&now, mode, wanted)
    };
    Ok((Made::InPlace, given))
}

/// What a link that `stat` tells of was given, when it was to have `mode`
/// and the owner and group `wanted`. Its own mode gives no access; one the
/// system does not keep (Linux) is told as not given.
fn link_given(stat: &rustix::fs::Stat, mode: u32, wanted: (u32, u32)) -> Given {
    let taken = Taken {
        mode: permissions_of(stat),
        owner: (stat.st_uid, stat.st_gid),
    };
    if taken.owner == wanted && taken.mode == mode {
        Given::Whole
    } else {
        Given::Less(taken)
    }
}

/// Give the link or the pipe `special`, made as `name` in `private`, a
/// directory nobody else writes in, its `attributes`. A link is never
/// followed: it takes its owner, its time, and its mode where the system
/// keeps one for a link (not Linux). A pipe is opened (for reading, without
/// waiting for a writer) to be given them as a file is. With what it was
/// given of them.
fn give_attributes(
    private: &OwnedFd,
    name: &OsStr,
    special: &Special,
    attributes: &Attributes,
    owner: bool,
    inode: Inode,
) -> Result<(Given, Option<File>)> {
    if matches!(special, Special::Symlink(_)) {
        let link = open_link(private, name)?;
        let before = fstat(&link)?;
        if inode_of(&before) != inode
            || FileType::from_raw_mode(before.st_mode) != FileType::Symlink
        {
            return Err(anyhow!("the temporary link changed during the restore"));
        }
        let given = give_link_attributes(&link, private, name, &before, attributes, owner)?;
        return Ok((given, Some(link)));
    }
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let opened = openat(private, name, flags, Mode::empty())?;
    if FileType::from_raw_mode(fstat(&opened)?.st_mode) != FileType::Fifo {
        return Err(anyhow!("what was made is not a pipe"));
    }
    let file = File::from(opened);
    Ok((apply(&file, attributes, owner)?, Some(file)))
}

fn open_link(directory: &OwnedFd, name: &OsStr) -> rustix::io::Result<File> {
    // Darwin opens the link itself with O_SYMLINK and rejects it with O_NOFOLLOW.
    #[cfg(target_os = "macos")]
    let link = OFlags::from_bits_retain(libc::O_SYMLINK.cast_unsigned()) | OFlags::NONBLOCK;
    #[cfg(not(target_os = "macos"))]
    let link = OFlags::PATH | OFlags::NOFOLLOW;
    openat(directory, name, link | OFlags::CLOEXEC, Mode::empty()).map(File::from)
}

fn give_link_attributes(
    link: &File,
    private: &OwnedFd,
    name: &OsStr,
    before: &rustix::fs::Stat,
    attributes: &Attributes,
    owner: bool,
) -> Result<Given> {
    use rustix::fs::{Gid, Uid};
    let wanted = (attributes.uid, attributes.gid);
    let mut stat = *before;
    if (stat.st_uid, stat.st_gid) != wanted {
        let uid = owner.then(|| Uid::from_raw(wanted.0));
        let gid = Some(Gid::from_raw(wanted.1));
        #[cfg(target_os = "macos")]
        let given = rustix::fs::fchown(link, uid, gid);
        #[cfg(not(target_os = "macos"))]
        let given = rustix::fs::chownat(link, "", uid, gid, AtFlags::EMPTY_PATH);
        let given = link_or_private_name(given, link, private, name, before, || {
            rustix::fs::chownat(private, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW)
        });
        match given {
            Ok(()) => stat = fstat(link)?,
            Err(err) if is_owner_not_given(err) => (),
            Err(err) => return Err(anyhow!("cannot give it its owner: {err}")),
        }
    }
    let mode = mode_for(attributes, stat.st_uid, stat.st_gid);
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        let given = rustix::fs::fchmod(link, as_mode(mode));
        #[cfg(target_os = "freebsd")]
        let given = rustix::fs::chmodat(link, "", as_mode(mode), AtFlags::EMPTY_PATH);
        match link_or_private_name(given, link, private, name, before, || {
            rustix::fs::chmodat(private, name, as_mode(mode), AtFlags::SYMLINK_NOFOLLOW)
        }) {
            Ok(()) | Err(Errno::NOTSUP | Errno::INVAL) => (),
            Err(err) => return Err(anyhow!("cannot give it its mode: {err}")),
        }
    }
    let times = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        last_modification: rustix::fs::Timespec {
            tv_sec: attributes.mtime_sec,
            tv_nsec: attributes.mtime_nsec.into(),
        },
    };
    #[cfg(target_os = "macos")]
    let given = rustix::fs::futimens(link, &times);
    #[cfg(not(target_os = "macos"))]
    let given = rustix::fs::utimensat(link, "", &times, AtFlags::EMPTY_PATH);
    link_or_private_name(given, link, private, name, before, || {
        rustix::fs::utimensat(private, name, &times, AtFlags::SYMLINK_NOFOLLOW)
    })
    .map_err(|err| anyhow!("cannot give it its modification time: {err}"))?;
    Ok(link_given(&fstat(link)?, mode, wanted))
}

/// Older kernels may require the name. It is in a private directory, and
/// the descriptor prevents reuse of its inode while checking the name.
fn link_or_private_name(
    result: rustix::io::Result<()>,
    link: &File,
    private: &OwnedFd,
    name: &OsStr,
    before: &rustix::fs::Stat,
    by_name: impl FnOnce() -> rustix::io::Result<()>,
) -> rustix::io::Result<()> {
    if !matches!(
        result,
        Err(Errno::INVAL | Errno::NOSYS | Errno::BADF | Errno::NOTSUP)
    ) {
        return result;
    }
    let named = statat(private, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if inode_of(&named) != inode_of(before) || fstat(link)?.st_nlink != 1 {
        return Err(Errno::STALE);
    }
    by_name()
}

/// The modification time on record, as the system takes it.
fn modified(attributes: &Attributes) -> Result<std::time::SystemTime> {
    let since = std::time::Duration::new(attributes.mtime_sec.unsigned_abs(), 0);
    let at = if attributes.mtime_sec >= 0 {
        std::time::UNIX_EPOCH.checked_add(since)
    } else {
        std::time::UNIX_EPOCH.checked_sub(since)
    };
    at.and_then(|at| {
        at.checked_add(std::time::Duration::from_nanos(
            attributes.mtime_nsec.into(),
        ))
    })
    .ok_or_else(|| anyhow!("its modification time is out of range"))
}

/// Make a pipe named `name` in `directory`, for its owner alone until it is
/// given its mode.
#[cfg(not(target_vendor = "apple"))]
fn make_fifo(directory: &OwnedFd, name: &OsStr) -> std::result::Result<(), Errno> {
    rustix::fs::mknodat(directory, name, FileType::Fifo, FILE_MODE, 0)
}

/// Pipes are not made on macOS, where this restore has no call that makes
/// one in a directory it holds open.
#[cfg(target_vendor = "apple")]
fn make_fifo(_directory: &OwnedFd, _name: &OsStr) -> std::result::Result<(), Errno> {
    Err(Errno::NOSYS)
}

/// The names that lead to a file from the root of a restore: those of its
/// absolute `path`, as its bytes have them.
///
/// # Errors
/// Returns an error if the path is not absolute, names no file, or has a `.`
/// or `..` in it: a path of a catalog has none, and one that did would lead
/// somewhere else than it says.
pub(super) fn names_of(path: &Path) -> Result<Vec<OsString>> {
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/") {
        return Err(anyhow!("its path on record is not absolute"));
    }
    let names: Vec<OsString> = bytes
        .split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty())
        .map(|name| OsStr::from_bytes(name).to_os_string())
        .collect();
    if names.is_empty() {
        return Err(anyhow!("its path on record names no file"));
    }
    if names
        .iter()
        .any(|name| name == "." || name == ".." || name.as_bytes().contains(&0))
    {
        return Err(anyhow!("its path on record does not lead straight to it"));
    }

    Ok(names)
}

/// The names that lead to a directory from the root of a restore: those of
/// [`names_of`], and none for `/` (a source of the whole system), whose place
/// is the directory restored into.
///
/// # Errors
/// As [`names_of`], for any other path.
pub(super) fn directory_names_of(path: &Path) -> Result<Vec<OsString>> {
    if path.as_os_str().as_bytes() == b"/" {
        return Ok(Vec::new());
    }
    names_of(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, PermissionsExt},
    };

    /// A directory to restore into, with nothing to keep out of.
    fn open(root: &Path, overwrite: bool) -> Result<Arc<Output>> {
        Output::open(
            root,
            OutputOptions {
                kept_free: Vec::new(),
                held: Vec::new(),
                overwrite,
                ..OutputOptions::default()
            },
        )
    }

    fn names(names: &[&str]) -> Vec<OsString> {
        names.iter().map(OsString::from).collect()
    }

    /// The mode bits of what is at `path` itself.
    fn mode(path: &Path) -> Result<u32> {
        Ok(std::fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
    }

    /// New files can inherit a directory group that the test process cannot give.
    fn set_file_group(file: &File) -> Result<()> {
        rustix::fs::fchown(file, None, Some(rustix::process::getegid()))?;
        Ok(())
    }

    /// Every temporary file of a restore that is left below `root`.
    fn leftovers(root: &Path) -> Result<Vec<PathBuf>> {
        let mut left = Vec::new();
        let mut directories = vec![root.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".backup-restore.")
                {
                    left.push(entry.path());
                } else if entry.file_type()?.is_dir() {
                    directories.push(entry.path());
                }
            }
        }
        Ok(left)
    }

    /// Another name of a file in place is that file, made in its staging
    /// and put in place like a file; a name taken is left alone, and one
    /// whose file is no longer where it was put is not linked to what is
    /// there now: it is to be written apart, and nothing is left of it.
    #[test]
    fn another_name_is_the_file_put_in_place_or_none() -> Result<()> {
        let root = tempfile::tempdir()?;
        let output = open(root.path(), false)?;
        let Stage::At(staged) = output.stage(&names(&["d", "first"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        std::io::Write::write_all(&mut &**staged.file(), b"content")?;
        let origin = staged.origin()?;
        assert_eq!(staged.publish(7)?, Written::Restored(7));

        let first = root.path().join("d/first");
        assert_eq!(
            output.link(&names(&["d", "e", "second"]), &origin)?,
            Linked::Restored
        );
        let second = root.path().join("d/e/second");
        assert_eq!(
            std::fs::metadata(&second)?.ino(),
            std::fs::metadata(&first)?.ino()
        );
        assert_eq!(std::fs::metadata(&first)?.nlink(), 2);
        std::fs::write(root.path().join("d/taken"), b"other")?;
        assert_eq!(
            output.link(&names(&["d", "taken"]), &origin)?,
            Linked::Exists
        );
        assert_eq!(std::fs::read(root.path().join("d/taken"))?, b"other");

        // Another file has the first name now; then none.
        std::fs::rename(&first, root.path().join("moved"))?;
        std::fs::write(&first, b"swapped")?;
        let swapped = output.link(&names(&["d", "third"]), &origin)?;
        assert!(matches!(swapped, Linked::Apart(_)), "{swapped:?}");
        std::fs::remove_file(&first)?;
        let gone = output.link(&names(&["d", "fourth"]), &origin)?;
        assert!(matches!(gone, Linked::Apart(_)), "{gone:?}");
        for name in ["d/third", "d/fourth"] {
            assert!(!root.path().join(name).exists());
        }
        assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
        assert_eq!(output.remove_stagings(), Vec::new());

        // With `overwrite`, a file that has the name is replaced.
        let output = open(root.path(), true)?;
        let Stage::At(staged) = output.stage(&names(&["again"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        let origin = staged.origin()?;
        assert_eq!(staged.publish(0)?, Written::Restored(0));
        assert_eq!(
            output.link(&names(&["d", "taken"]), &origin)?,
            Linked::Restored
        );
        assert_eq!(
            std::fs::metadata(root.path().join("d/taken"))?.ino(),
            std::fs::metadata(root.path().join("again"))?.ino()
        );
        assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
        Ok(())
    }

    #[test]
    fn a_path_gives_the_names_that_lead_to_the_file() -> Result<()> {
        assert_eq!(
            names_of(Path::new("/a/b/c.txt"))?,
            names(&["a", "b", "c.txt"])
        );
        // More slashes are not more names.
        assert_eq!(names_of(Path::new("//a///b/"))?, names(&["a", "b"]));
        // A name is the bytes it has, text or not.
        let odd = OsString::from_vec(b"caf\xe9 \n".to_vec());
        let mut path = PathBuf::from("/a");
        path.push(&odd);
        assert_eq!(names_of(&path)?, vec![OsString::from("a"), odd]);
        // Dots that are part of a name are names.
        assert_eq!(
            names_of(Path::new("/a/..b/c../..."))?,
            names(&["a", "..b", "c..", "..."])
        );

        Ok(())
    }

    /// A path that would lead somewhere else than under the root is refused.
    #[test]
    fn a_path_that_does_not_lead_straight_to_a_file_is_refused() {
        for path in [
            "relative/file",
            "",
            "/",
            "//",
            "/a/../b",
            "/..",
            "/a/..",
            "/a/./b",
            "/./a",
            "/a/.",
            "../a",
        ] {
            assert!(names_of(Path::new(path)).is_err(), "{path:?}");
        }
        let nul = OsString::from_vec(b"/a/b\0c".to_vec());
        assert!(names_of(Path::new(&nul)).is_err());
    }

    /// `/`, a source of the whole system, is the directory restored into;
    /// any other directory has the names of its path.
    #[test]
    fn the_root_of_the_system_is_the_directory_restored_into() -> Result<()> {
        assert_eq!(directory_names_of(Path::new("/"))?, Vec::<OsString>::new());
        assert_eq!(directory_names_of(Path::new("/a/b"))?, names(&["a", "b"]));
        for path in ["", "//", "relative", "/a/.."] {
            assert!(directory_names_of(Path::new(path)).is_err(), "{path:?}");
        }
        Ok(())
    }

    /// A file is written with its directories, for its owner alone, and no
    /// temporary file is left.
    #[test]
    fn a_file_is_written_with_the_directories_on_its_way() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("not").join("yet");
        let output = open(&root, false)?;

        assert_eq!(
            output.write(&names(&["a", "b", "c.txt"]), b"content")?,
            Written::Restored(7)
        );
        assert_eq!(
            output.write(&names(&["a", "empty"]), b"")?,
            Written::Restored(0)
        );
        assert_eq!(
            output.write(&names(&["top"]), b"top")?,
            Written::Restored(3)
        );

        assert_eq!(
            std::fs::read(root.join("a").join("b").join("c.txt"))?,
            b"content"
        );
        assert_eq!(std::fs::read(root.join("a").join("empty"))?, b"");
        assert_eq!(std::fs::read(root.join("top"))?, b"top");
        for file in [root.join("a").join("b").join("c.txt"), root.join("top")] {
            assert_eq!(mode(&file)?, 0o600, "{file:?}");
        }
        for directory in [
            root.clone(),
            dir.path().join("not"),
            root.join("a"),
            root.join("a").join("b"),
        ] {
            assert_eq!(mode(&directory)?, 0o700, "{directory:?}");
        }
        assert_eq!(leftovers(&root)?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// A directory that is there already is used as it is.
    #[test]
    fn a_directory_that_exists_keeps_its_mode() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared)?;
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755))?;

        let output = open(dir.path(), false)?;
        output.write(&names(&["shared", "file"]), b"x")?;
        assert_eq!(mode(&shared)?, 0o755);

        Ok(())
    }

    fn recorded(mode: u32, uid: u32, gid: u32) -> Attributes {
        Attributes {
            mode,
            uid,
            gid,
            mtime_sec: 1_600_000_000,
            mtime_nsec: 5,
            birth_time: None,
            flags: crate::utils::file_flags::Observation::Omitted,
        }
    }

    /// The bits on record are for those on record: the set-user-id bit for
    /// the owner, the set-group-id bit for the group, and the group's access
    /// for its members; another group gets what everyone else gets.
    #[test]
    fn a_mode_is_given_for_whom_it_was_recorded() {
        let attributes = recorded(0o6754, 10, 20);
        assert_eq!(mode_for(&attributes, 10, 20), 0o6754);
        assert_eq!(mode_for(&attributes, 11, 20), 0o2754);
        assert_eq!(mode_for(&attributes, 10, 21), 0o4744);
        assert_eq!(mode_for(&attributes, 11, 21), 0o0744);
        // Another group: neither its members nor those of the recorded one,
        // now among everyone else, gain access.
        assert_eq!(mode_for(&recorded(0o0757, 10, 20), 10, 21), 0o0755);
        assert_eq!(mode_for(&recorded(0o0771, 10, 20), 10, 21), 0o0711);
        assert_eq!(mode_for(&recorded(0o0640, 10, 20), 10, 21), 0o0600);
        assert_eq!(mode_for(&recorded(0o0604, 10, 20), 10, 21), 0o0600);
        // Another owner: the recorded one, now in the group or among
        // everyone else, gains nothing either.
        assert_eq!(mode_for(&recorded(0o0077, 10, 20), 11, 20), 0o0000);
        assert_eq!(mode_for(&recorded(0o1777, 10, 20), 11, 21), 0o1777);
    }

    /// What an entry took is told by its kind: a lost sticky bit matters
    /// for a directory others may write in, and nothing gives others more
    /// but their own bits and set-id bits.
    #[test]
    fn what_an_entry_took_is_told_by_its_kind() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("file"), b"x")?;
        let with = |path: &Path, mode: u32| -> Result<rustix::fs::Stat> {
            let mut stat = rustix::fs::stat(path)?;
            stat.st_mode = (stat.st_mode & !0o7777) | as_mode(mode).bits();
            Ok(stat)
        };
        let directory = |mode| with(dir.path(), mode);
        let file = |mode| with(&dir.path().join("file"), mode);
        let me = rustix::fs::stat(dir.path())?;
        let owner = (me.st_uid, me.st_gid);

        assert_eq!(given(&directory(0o1777)?, 0o1777, owner), Given::Whole);
        // Others may remove what is in it.
        assert!(matches!(
            given(&directory(0o0777)?, 0o1777, owner),
            Given::Wider(_)
        ));
        // Nobody else may write in it: nobody gains.
        assert!(matches!(
            given(&directory(0o0700)?, 0o1700, owner),
            Given::Less(_)
        ));
        // A file without its sticky bit gives nobody more.
        assert!(matches!(
            given(&file(0o0600)?, 0o1600, owner),
            Given::Less(_)
        ));
        assert!(matches!(
            given(&file(0o0644)?, 0o0600, owner),
            Given::Wider(_)
        ));
        assert!(matches!(
            given(&file(0o4600)?, 0o0600, owner),
            Given::Wider(_)
        ));
        // More for its owner alone gives others nothing.
        assert!(matches!(
            given(&file(0o0700)?, 0o0600, owner),
            Given::Less(_)
        ));
        // A set-group-id directory runs nothing.
        assert!(matches!(
            given(&directory(0o2755)?, 0o0755, owner),
            Given::Less(_)
        ));
        assert!(matches!(
            given(&directory(0o0770)?, 0o1770, owner),
            Given::Wider(_)
        ));
        Ok(())
    }

    /// A refused mode is tried again with as many of its set-id and sticky
    /// bits as can be kept; a failure is no refusal.
    #[test]
    fn a_refused_mode_keeps_as_many_bits_as_it_can() {
        assert_eq!(modes_to_try(0o0755), vec![0o0755]);
        assert_eq!(modes_to_try(0o6740), vec![0o6740, 0o2740, 0o4740, 0o0740]);
        assert_eq!(modes_to_try(0o3777), vec![0o3777, 0o1777, 0o2777, 0o0777]);
        assert!(is_bit_refused(Errno::PERM) && !is_bit_refused(Errno::IO));
        assert!(is_owner_not_given(Errno::ACCESS) && !is_owner_not_given(Errno::IO));
    }

    /// A restorer that cannot give a file its owner does not give it the
    /// set-id bits, nor its group's access to another group, and says so.
    #[test]
    fn a_file_of_another_owner_is_not_given_its_rights() -> Result<()> {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("program");
        std::fs::write(&path, b"x")?;
        let file = File::open(&path)?;
        set_file_group(&file)?;
        // Root's, with a group no one restoring here is one of.
        let given = apply(&file, &recorded(0o6770, 0, 0x7fff_fff0), false)?;
        assert!(matches!(given, Given::Less(Taken { mode: 0o0700, .. })));
        assert_eq!(mode(&path)?, 0o0700);
        let metadata = std::fs::metadata(&path)?;
        assert_eq!(
            (metadata.mtime(), metadata.mtime_nsec()),
            (1_600_000_000, 5)
        );
        // Its own: as on record.
        let me = (metadata.uid(), metadata.gid());
        assert_eq!(
            apply(&file, &recorded(0o2750, me.0, me.1), false)?,
            Given::Whole
        );
        assert_eq!(mode(&path)? & 0o777, 0o750);

        Ok(())
    }

    /// A directory is settled as it was made, and nothing else: one that took
    /// its place since is refused, and so is a path that reaches, as another
    /// directory of the restore, one that was reached as another.
    #[test]
    fn a_directory_is_settled_as_it_was_made() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        let attributes = recorded(0o750, 0, 0);
        let made = output.make_directory(&names(&["d"]), &attributes, None)?.0;
        std::fs::rename(dir.path().join("d"), dir.path().join("moved"))?;
        std::fs::create_dir(dir.path().join("d"))?;
        let Err(err) = output.settle_directory(&names(&["d"]), made, &attributes, false) else {
            return Err(anyhow!("settled a directory that was not made"));
        };
        assert!(
            err.to_string().contains("not the directory that was made"),
            "{err:#}"
        );

        // `e` as a volume that ignores case would give it to `E` as well.
        let path = dir.path().join("e");
        std::fs::create_dir(&path)?;
        let made = inode_of(&lstat(&path)?);
        output.directories.remember(made, Path::new("E"))?;
        let Err(err) = output.make_directory(&names(&["e"]), &attributes, None) else {
            return Err(anyhow!("merged two directories"));
        };
        assert!(
            err.to_string()
                .contains("another directory of this restore"),
            "{err:#}"
        );

        Ok(())
    }

    #[test]
    fn the_same_directory_at_the_same_path_can_have_a_new_parent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        let names = names(&["parent", "child"]);
        let me = std::fs::metadata(dir.path())?;
        let attributes = recorded(0o750, me.uid(), me.gid());
        let (made, _) = output.make_directory(&names, &attributes, None)?;

        std::fs::rename(dir.path().join("parent"), dir.path().join("old"))?;
        std::fs::create_dir(dir.path().join("parent"))?;
        std::fs::rename(
            dir.path().join("old/child"),
            dir.path().join("parent/child"),
        )?;

        assert!(matches!(
            output.settle_directory(&names, made, &attributes, false)?.0,
            Settled::Applied(_)
        ));
        assert_eq!(mode(&dir.path().join("parent/child"))?, 0o750);
        Ok(())
    }

    /// A selected directory of the restorer's own that exists, or any with
    /// `overwrite`, gives nobody but its owner more than the mode on record
    /// from the moment it is used, and takes that mode when it is settled.
    #[test]
    fn a_directory_that_exists_is_narrowed_at_once() -> Result<()> {
        for overwrite in [false, true] {
            let dir = tempfile::tempdir()?;
            let open_one = dir.path().join("open");
            std::fs::create_dir(&open_one)?;
            std::fs::set_permissions(&open_one, std::fs::Permissions::from_mode(0o1777))?;
            let output = open(dir.path(), overwrite)?;
            let me = std::fs::metadata(&open_one)?;
            let attributes = recorded(0o710, me.uid(), me.gid());
            let made = output
                .make_directory(&names(&["open"]), &attributes, None)?
                .0;
            // The sticky bit it had stays while it is filled.
            assert_eq!(mode(&open_one)? & 0o1077, 0o1010);
            output.write(&names(&["open", "secret"]), b"x")?;
            let settled = output.settle_directory(&names(&["open"]), made, &attributes, false)?;
            let found = Settled::Found {
                given: Given::Whole,
                changed: true,
            };
            assert_eq!(settled, (found, Vec::new()));
            assert_eq!(mode(&open_one)?, 0o710);
        }

        Ok(())
    }

    /// A directory of the restorer's own that exists takes the mode and the
    /// time on record when it is settled, and one that has them is not
    /// touched (its change time stays). The temporary directories of another
    /// restore in it are told, and left; anything else is not one.
    #[test]
    fn a_directory_that_exists_is_settled_and_its_leftovers_told() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let there = dir.path().join("there");
        std::fs::create_dir(&there)?;
        std::fs::set_permissions(&there, std::fs::Permissions::from_mode(0o700))?;
        let stale = format!("{TEMPORARY_PREFIX}{:032x}.3.tmp", 0xabc_u128);
        std::fs::create_dir(there.join(&stale))?;
        std::fs::write(
            there.join(format!("{TEMPORARY_PREFIX}{:032x}.4.tmp", 1)),
            b"",
        )?;
        std::fs::create_dir(there.join(format!("{TEMPORARY_PREFIX}short.5.tmp")))?;
        let output = open(dir.path(), false)?;
        let me = std::fs::metadata(&there)?;
        let mine = recorded(0o750, me.uid(), me.gid());
        let made = output.make_directory(&names(&["there"]), &mine, None)?.0;
        let settled = output.settle_directory(&names(&["there"]), made, &mine, false)?;
        let found = Settled::Found {
            given: Given::Whole,
            changed: true,
        };
        assert_eq!(settled, (found, vec![OsString::from(&stale)]));
        let metadata = std::fs::metadata(&there)?;
        assert_eq!(mode(&there)?, 0o750);
        assert_eq!(
            (metadata.mtime(), metadata.mtime_nsec()),
            (1_600_000_000, 5)
        );
        assert!(there.join(&stale).is_dir());

        // Another restore finds it with them. UFS can still update ctime
        // while settling the link count from an earlier staging removal.
        for _ in 0..5 {
            let before = std::fs::metadata(&there)?;
            std::thread::sleep(std::time::Duration::from_millis(20));
            let output = open(dir.path(), false)?;
            let made = output.make_directory(&names(&["there"]), &mine, None)?.0;
            let again = output.settle_directory(&names(&["there"]), made, &mine, false)?;
            let found = Settled::Found {
                given: Given::Whole,
                changed: false,
            };
            assert_eq!(again.0, found);
            let after = std::fs::metadata(&there)?;
            if (after.ctime(), after.ctime_nsec()) == (before.ctime(), before.ctime_nsec()) {
                return Ok(());
            }
        }
        anyhow::bail!("directory change time moved on every restore");
    }

    /// As root, a selected directory of another owner than the one on record
    /// (and than root) is used as it is and not settled: told when its mode
    /// or owner differs from those on record, and not restored into when it
    /// gives others more. With `overwrite`, it is settled.
    #[test]
    fn a_directory_of_another_owner_is_left_as_it_is() -> Result<()> {
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let theirs = dir.path().join("theirs");
        std::fs::create_dir(&theirs)?;
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o750))?;
        let other = Some(rustix::fs::Uid::from_raw(2000));
        rustix::fs::chown(&theirs, other, Some(rustix::fs::Gid::from_raw(2000)))?;
        let before = modified(&theirs)?;
        let output = open(dir.path(), false)?;
        let attributes = recorded(0o700, 1500, 1500);
        let made = output
            .make_directory(&names(&["theirs"]), &attributes, None)
            .map(|(made, _)| made);
        // Wider than on record: nothing is restored into it.
        let Err(err) = made else {
            return Err(anyhow!("restored into a wider directory of another owner"));
        };
        assert!(err.to_string().contains("--overwrite"), "{err:#}");
        assert_eq!(mode(&theirs)?, 0o750);

        // No wider than on record (for another owner and group, 0700).
        std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o700))?;
        let attributes = recorded(0o750, 1500, 1500);
        let made = output
            .make_directory(&names(&["theirs"]), &attributes, None)?
            .0;
        let settled = output.settle_directory(&names(&["theirs"]), made, &attributes, true)?;
        assert_eq!(settled, (Settled::Differs, Vec::new()));
        let metadata = std::fs::metadata(&theirs)?;
        assert_eq!((metadata.uid(), mode(&theirs)?), (2000, 0o700));
        assert_eq!(modified(&theirs)?, before);
        // Of the owner on record: the restorer's own.
        let attributes = recorded(0o700, 2000, 2000);
        assert!(is_own(&rustix::fs::stat(&theirs)?, &attributes));

        let output = open(dir.path(), true)?;
        let attributes = recorded(0o700, 1500, 1500);
        let made = output
            .make_directory(&names(&["theirs"]), &attributes, None)?
            .0;
        let settled = output.settle_directory(&names(&["theirs"]), made, &attributes, true)?;
        let found = Settled::Found {
            given: Given::Whole,
            changed: true,
        };
        assert_eq!(settled, (found, Vec::new()));
        assert_eq!(std::fs::metadata(&theirs)?.uid(), 1500);
        Ok(())
    }

    /// A directory above what is selected that gives others more than on
    /// record is not restored into as it is; a selected one gives them no
    /// more from the start (the sticky bit matters only where others may
    /// write).
    #[test]
    fn a_wider_directory_is_not_restored_into_as_it_is() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let wide = dir.path().join("wide");
        std::fs::create_dir(&wide)?;
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777))?;
        let me = std::fs::metadata(&wide)?;
        let attributes = recorded(0o1700, me.uid(), me.gid());
        let below = Some(OsStr::new("below"));
        let Err(err) =
            open(dir.path(), false)?.make_directory(&names(&["wide"]), &attributes, below)
        else {
            return Err(anyhow!("restored into a directory wider than on record"));
        };
        assert!(
            err.to_string()
                .contains("a restore of the directory itself with --overwrite gives it its own"),
            "{err:#}"
        );
        assert_eq!(mode(&wide)?, 0o777);

        // Nobody else may write in it: the sticky bit is left to the settle.
        for overwrite in [false, true] {
            std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777))?;
            open(dir.path(), overwrite)?.make_directory(&names(&["wide"]), &attributes, None)?;
            assert_eq!(mode(&wide)?, 0o0700);
        }
        assert!(!gives_more(0o1700, 0o1777) && gives_more(0o0777, 0o1777));
        assert!(gives_more(0o0750, 0o0700) && !gives_more(0o0700, 0o0750));

        // Above what is selected, with `wider_modes`, it is taken as it is,
        // and told.
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755))?;
        let wider = Output::open(
            dir.path(),
            OutputOptions {
                wider_modes: true,
                ..OutputOptions::default()
            },
        )?;
        let (_, found) =
            wider.make_directory(&names(&["wide"]), &attributes, Some(OsStr::new("below")))?;
        assert!(matches!(
            found,
            Found::Existing {
                wider: Some(Taken { mode: 0o755, .. }),
                opened: None
            }
        ));
        assert_eq!(mode(&wide)?, 0o755);

        // One its owner may not write in is also opened, with --overwrite.
        if !rustix::process::geteuid().is_root() {
            std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o555))?;
            let both = Output::open(
                dir.path(),
                OutputOptions {
                    wider_modes: true,
                    overwrite: true,
                    ..OutputOptions::default()
                },
            )?;
            let (made, found) =
                both.make_directory(&names(&["wide"]), &attributes, Some(OsStr::new("below")))?;
            assert!(matches!(
                found,
                Found::Existing {
                    wider: Some(Taken { mode: 0o555, .. }),
                    opened: Some(0o555)
                }
            ));
            assert_eq!(mode(&wide)?, 0o755);
            both.put_back_mode(&names(&["wide"]), made, 0o555)?;
            assert_eq!(mode(&wide)?, 0o555);
            std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755))?;
        }

        Ok(())
    }

    /// What this restore made is known by the owner the volume gives what it
    /// makes: the restorer, or, where the volume gives another (owners
    /// squashed), that one, learnt from a file made for it; anything else
    /// took its name.
    #[test]
    fn what_was_made_is_known_by_the_owner_the_volume_gives() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        std::fs::create_dir(dir.path().join("d"))?;
        let mut stat = rustix::fs::stat(dir.path().join("d"))?;
        assert!(output.is_made_here(&output.root, &stat)?);
        let me = stat.st_uid;
        stat.st_uid = me.wrapping_add(1);
        assert!(!output.is_made_here(&output.root, &stat)?);
        // The file made to learn it is gone.
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
        // A volume that gives what is made another owner.
        let device = inode_of(&stat).0;
        output
            .volume_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(device, stat.st_uid);
        assert!(output.is_made_here(&output.root, &stat)?);

        Ok(())
    }

    /// Without `overwrite`, whatever has the name of a file stays as it is.
    #[test]
    fn what_exists_is_left_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;

        std::fs::write(dir.path().join("file"), b"mine")?;
        std::fs::create_dir(dir.path().join("directory"))?;
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("dangling"))?;
        std::fs::write(dir.path().join("elsewhere"), b"target")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("link"))?;

        for name in ["file", "dangling", "link"] {
            assert_eq!(
                output.write(&names(&[name]), b"restored")?,
                Written::Exists,
                "{name}"
            );
        }
        // A directory is in the way with or without `overwrite`, and says so.
        assert!(output.write(&names(&["directory"]), b"restored").is_err());
        assert_eq!(std::fs::read(dir.path().join("file"))?, b"mine");
        assert!(dir.path().join("directory").is_dir());
        assert!(!dir.path().join("nowhere").exists());
        assert_eq!(std::fs::read(dir.path().join("elsewhere"))?, b"target");
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// With `overwrite`, a file or a link is replaced (the link, not what it
    /// leads to), and a directory is not.
    #[test]
    fn overwrite_replaces_a_file_or_a_link_and_never_a_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), true)?;

        std::fs::write(dir.path().join("file"), b"mine")?;
        std::fs::set_permissions(
            dir.path().join("file"),
            std::fs::Permissions::from_mode(0o644),
        )?;
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("dangling"))?;
        std::fs::write(dir.path().join("elsewhere"), b"target")?;
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("link"))?;
        // A link to a directory is a link: replaced, and the directory stays.
        let led_to = dir.path().join("led-to");
        std::fs::create_dir(&led_to)?;
        std::os::unix::fs::symlink(&led_to, dir.path().join("link-to-directory"))?;

        for name in ["file", "dangling", "link", "link-to-directory"] {
            assert_eq!(
                output.write(&names(&[name]), b"restored")?,
                Written::Restored(8),
                "{name}"
            );
            let path = dir.path().join(name);
            assert!(std::fs::symlink_metadata(&path)?.is_file(), "{name}");
            assert_eq!(std::fs::read(&path)?, b"restored", "{name}");
            // A new file, with the mode of a restored one.
            assert_eq!(mode(&path)?, 0o600, "{name}");
        }
        assert!(!dir.path().join("nowhere").exists());
        assert_eq!(std::fs::read(dir.path().join("elsewhere"))?, b"target");
        assert_eq!(std::fs::read_dir(&led_to)?.count(), 0);

        let directory = dir.path().join("directory");
        std::fs::create_dir(&directory)?;
        std::fs::write(directory.join("kept"), b"kept")?;
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty)?;
        for name in ["directory", "empty"] {
            assert!(
                output.write(&names(&[name]), b"restored").is_err(),
                "{name}"
            );
        }
        assert_eq!(std::fs::read(directory.join("kept"))?, b"kept");
        assert!(empty.is_dir());
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// Below the root, a name on the way to a file has to be a directory
    /// itself: a link to one is not followed, so nothing is written where the
    /// link leads.
    #[test]
    fn a_link_on_the_way_is_not_followed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(root.join("real"))?;
        std::fs::create_dir(&outside)?;
        std::os::unix::fs::symlink(&outside, root.join("link"))?;
        std::os::unix::fs::symlink(&outside, root.join("real").join("deep"))?;
        std::fs::write(root.join("file"), b"a file")?;

        for overwrite in [false, true] {
            let output = open(&root, overwrite)?;
            for way in [
                names(&["link", "x"]),
                names(&["link", "sub", "x"]),
                names(&["real", "deep", "x"]),
                names(&["file", "x"]),
            ] {
                let refused = output.write(&way, b"restored");
                assert!(refused.is_err(), "{way:?}");
            }
            assert_eq!(std::fs::read_dir(&outside)?.count(), 0);
            assert_eq!(std::fs::read(root.join("file"))?, b"a file");
        }
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// The root is what it leads to, when it is a link.
    #[test]
    fn the_root_may_be_a_link() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real");
        std::fs::create_dir(&real)?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link)?;

        let output = open(&link, false)?;
        assert_eq!(
            output.write(&names(&["a", "b"]), b"x")?,
            Written::Restored(1)
        );
        assert_eq!(std::fs::read(real.join("a").join("b"))?, b"x");

        Ok(())
    }

    /// Two names that are one file on the filesystem (as `A` and `a` are on
    /// some) are a conflict: the second does not take the place of the first,
    /// with or without `overwrite`.
    #[test]
    fn another_name_of_a_restored_file_is_a_conflict() -> Result<()> {
        for overwrite in [false, true] {
            let dir = tempfile::tempdir()?;
            let output = open(dir.path(), overwrite)?;
            assert_eq!(
                output.write(&names(&["a"]), b"first")?,
                Written::Restored(5)
            );
            // The same file under a second name, as a filesystem that takes
            // names in any case would have it.
            match std::fs::hard_link(dir.path().join("a"), dir.path().join("A")) {
                Ok(()) => {}
                // This filesystem is one of those: `A` is `a` already.
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }

            let Err(err) = output.write(&names(&["A"]), b"second") else {
                return Err(anyhow!("the second name was written"));
            };
            assert!(
                err.to_string().contains("another file of this restore"),
                "{err:#}"
            );
            assert_eq!(std::fs::read(dir.path().join("a"))?, b"first");
            assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
        }

        Ok(())
    }

    /// Many writers of one name leave one whole file, and each of the others
    /// is told that it did not write.
    #[test]
    fn one_of_many_writers_of_a_name_wins() -> Result<()> {
        for overwrite in [false, true] {
            let dir = tempfile::tempdir()?;
            let output = open(dir.path(), overwrite)?;
            let contents: Vec<Vec<u8>> = (0..16_u8).map(|writer| vec![writer; 4096]).collect();

            let written: Vec<Result<Written>> = std::thread::scope(|scope| {
                // All of them at work before the first is waited for.
                let mut writers = Vec::new();
                for content in &contents {
                    writers
                        .push(scope.spawn(|| output.write_staged(&names(&["d", "file"]), content)));
                }
                writers
                    .into_iter()
                    .map(|writer| writer.join().unwrap_or_else(|_| Err(anyhow!("panicked"))))
                    .collect()
            });

            let restored = written
                .iter()
                .filter(|written| matches!(written, Ok(Written::Restored(4096))))
                .count();
            assert_eq!(restored, 1, "{written:?}");
            let in_place = std::fs::read(dir.path().join("d").join("file"))?;
            assert!(contents.contains(&in_place));
            assert_eq!(output.remove_stagings(), Vec::new());
            assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
        }

        Ok(())
    }

    /// A name that is taken is passed over.
    #[test]
    fn a_temporary_name_that_is_taken_is_passed_over() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        // The names that this restore tries first.
        let taken: Vec<PathBuf> = (0..8)
            .map(|sequence| dir.path().join(output.temporary_name(sequence)))
            .collect();
        for path in &taken {
            std::fs::write(path, b"not of this restore")?;
        }

        assert_eq!(output.write(&names(&["file"]), b"x")?, Written::Restored(1));
        assert_eq!(std::fs::read(dir.path().join("file"))?, b"x");
        // What was there is not this restore's to remove.
        for path in &taken {
            assert_eq!(std::fs::read(path)?, b"not of this restore");
        }

        Ok(())
    }

    /// The names of the temporary files of two restores differ, and cannot be
    /// told beforehand.
    #[test]
    fn the_name_of_a_temporary_file_cannot_be_told_beforehand() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (first, second) = (open(dir.path(), false)?, open(dir.path(), false)?);

        assert_ne!(first.temporary_name(0), second.temporary_name(0));
        assert_ne!(first.temporary_name(0), first.temporary_name(1));
        let name = first.temporary_name(7);
        let name = name.to_string_lossy();
        // 128 bits, spelled in 32 digits.
        assert_eq!(name.len(), ".backup-restore.".len() + 32 + ".7.tmp".len());
        assert!(name.starts_with(".backup-restore.") && name.ends_with(".7.tmp"));

        Ok(())
    }

    /// A staging is held only while a file is in it: files in many
    /// directories, done one after another, hold none open after, and leave
    /// nothing.
    #[test]
    fn a_substituted_temporary_name_is_removed_before_publication() -> Result<()> {
        use std::{
            fs,
            os::unix::fs::{FileExt, symlink},
        };

        let root = tempfile::tempdir()?;
        let victim = root.path().join("victim");
        fs::write(&victim, b"unrelated")?;
        for overwrite in [false, true] {
            let output = open(root.path(), overwrite)?;
            let Stage::At(staged) = output.stage_parkable(&names(&["file"]))? else {
                return Err(anyhow!("expected a new stage"));
            };
            let temporary = root.path().join(staged.temporary_path());
            staged.file().write_all_at(b"restored", 0)?;
            fs::remove_file(&temporary)?;
            symlink(&victim, &temporary)?;
            let err = staged
                .publish(8)
                .err()
                .ok_or_else(|| anyhow!("published a replacement"))?;
            assert!(format!("{err:#}").contains("temporary file changed"));
            assert!(fs::symlink_metadata(&temporary).is_err());
            assert!(fs::symlink_metadata(root.path().join("file")).is_err());
            assert_eq!(fs::read(&victim)?, b"unrelated");
        }
        Ok(())
    }

    #[test]
    fn a_replacement_at_the_public_name_is_reported_and_kept() -> Result<()> {
        use std::{fs, os::unix::fs::FileExt};

        for overwrite in [false, true] {
            let root = tempfile::tempdir()?;
            let output = open(root.path(), overwrite)?;
            let public = root.path().join("file");
            let replacement = root.path().join("replacement");
            fs::write(&replacement, b"other writer")?;
            let Stage::At(staged) = output.stage(&names(&["file"]))? else {
                return Err(anyhow!("nothing was staged"));
            };
            staged.file().write_all_at(b"restored", 0)?;
            let target = public.clone();
            let moved = std::rc::Rc::new(std::cell::Cell::new(None));
            let result = moved.clone();
            AFTER_MOVE.set(Some(Box::new(move || {
                result.set(Some(fs::rename(replacement, target)));
            })));
            let published = staged.publish(8);
            moved
                .take()
                .ok_or_else(|| anyhow!("publication did not reach the move"))??;
            let Err(err) = published else {
                return Err(anyhow!("reported the replacement as restored"));
            };
            assert!(
                err.to_string().contains("not the file that was written"),
                "{err:#}"
            );
            assert_eq!(fs::read(&public)?, b"other writer");
            assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
        }
        Ok(())
    }

    /// The temporary files below `root`, in any directory.
    fn temporary_files(root: &Path) -> Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        let mut directories = vec![root.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    directories.push(entry.path());
                } else if entry
                    .file_name()
                    .as_bytes()
                    .starts_with(TEMPORARY_PREFIX.as_bytes())
                {
                    found.push(entry.path());
                }
            }
        }
        Ok(found)
    }

    /// What the next step that puts something in place leaves right after
    /// it: the temporary files below `root`, and how many names `public`
    /// has. Taken once the step is done.
    type AfterTheStep = std::rc::Rc<std::cell::Cell<Option<Result<(Vec<PathBuf>, u64)>>>>;

    fn watch_the_step(root: &Path, public: &Path) -> AfterTheStep {
        let seen = AfterTheStep::default();
        let (result, root, public) = (seen.clone(), root.to_path_buf(), public.to_path_buf());
        AFTER_MOVE.set(Some(Box::new(move || {
            let names = std::fs::metadata(&public).map(|metadata| metadata.nlink());
            result.set(Some(
                temporary_files(&root).and_then(|left| Ok((left, names?))),
            ));
        })));
        seen
    }

    #[cfg(target_os = "macos")]
    fn saved_delete_denial(root: &Path) -> Result<(Attributes, Metadata)> {
        use crate::utils::attributes::restore::{Acl, Slot, read_acl};

        let source = root.join("source");
        let wanted = {
            let file = File::create(&source)?;
            set_mode(&file, 0o644)?;
            crate::utils::stat::Observed::of_stat(&fstat(&file)?).attributes
        };
        let changed = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone deny delete"])
            .arg(&source)
            .status()?;
        let stored = File::open(&source).and_then(|file| read_acl(file.as_fd(), Slot::Access));
        // Remove the test denial before asserting anything about the native call.
        let cleared = std::process::Command::new("/bin/chmod")
            .arg("-N")
            .arg(&source)
            .status()?;
        assert!(changed.success() && cleared.success());
        let (kind, value) = stored?.context("delete ACL missing")?;
        let saved = Metadata::test_whole(
            Acl {
                kind,
                value: &value,
            },
            wanted.mode,
        )?;
        Ok((wanted, saved))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_stop_at_the_rename_leaves_a_delete_denial_private_and_different() -> Result<()> {
        use crate::utils::attributes::restore::{Slot, read_acl};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let root = tempfile::tempdir()?;
        let _clear = crate::engine::testing::ClearMacAcls::new(root.path());
        let (wanted, saved) = saved_delete_denial(root.path())?;
        let output = open(root.path(), false)?;
        let names = names(&["file"]);
        let Stage::At(staged) = output.stage(&names)? else {
            return Err(anyhow!("no stage"));
        };
        let public = root.path().join("file");
        AFTER_MOVE.with(|hook| {
            hook.set(Some(Box::new(|| {
                std::panic::resume_unwind(Box::new("stop before ACL"))
            })));
        });
        assert!(
            catch_unwind(AssertUnwindSafe(
                || staged.publish_metadata(0, &wanted, false, &saved)
            ))
            .is_err()
        );
        assert_eq!(mode(&public)? & 0o077, 0);
        assert_eq!(read_acl(File::open(&public)?.as_fd(), Slot::Access)?, None);
        let Examined::File(existing) = output.examine(&names, 0)? else {
            return Err(anyhow!("no published file"));
        };
        assert!(
            existing
                .compare_metadata(&wanted, false, &saved)
                .1
                .differs()
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn late_delete_denials_follow_the_removal_of_the_linked_temporary_name() -> Result<()> {
        use crate::utils::attributes::restore::{Slot, read_acl};

        for refuse_removal in [false, true] {
            let root = tempfile::tempdir()?;
            let _clear = crate::engine::testing::ClearMacAcls::new(root.path());
            let (wanted, saved) = saved_delete_denial(root.path())?;
            let output = open(root.path(), false)?;
            output.rename_refused.store(true, Ordering::Relaxed);
            let Stage::At(staged) = output.stage(&names(&["file"]))? else {
                return Err(anyhow!("no stage"));
            };
            let public = root.path().join("file");
            let temporary = root.path().join(staged.temporary_path());
            let after_move = std::rc::Rc::new(std::cell::Cell::new(None));
            let result = after_move.clone();
            let linked = public.clone();
            AFTER_MOVE.set(Some(Box::new(move || {
                result.set(Some((|| -> Result<()> {
                    assert_eq!(std::fs::metadata(&linked)?.nlink(), 2);
                    assert_eq!(mode(&linked)?, 0o600);
                    assert_eq!(read_acl(File::open(&linked)?.as_fd(), Slot::Access)?, None);
                    if refuse_removal {
                        std::fs::rename(&temporary, temporary.with_extension("left"))?;
                        std::fs::write(&temporary, b"substituted")?;
                    }
                    Ok(())
                })()));
            })));
            let published = staged.publish_metadata(0, &wanted, false, &saved);
            after_move
                .take()
                .context("publication did not link the file")??;
            let (written, _, problems, cleared) = published?;
            assert_eq!(cleared, !refuse_removal);
            assert_eq!(written, Written::Restored(0));
            let left = output.remove_stagings();
            let acl = read_acl(File::open(&public)?.as_fd(), Slot::Access)?;
            if refuse_removal {
                assert!(problems.access_fallback());
                assert!(left.iter().any(|(_, why)| why.contains("temporary file")));
                assert_eq!(acl, None);
                assert_eq!(mode(&public)?, 0o600);
            } else {
                assert!(!problems.access_fallback());
                assert!(left.is_empty(), "{left:?}");
                assert_eq!(std::fs::metadata(&public)?.nlink(), 1);
                assert_eq!(mode(&public)?, wanted.mode);
                assert!(acl.is_some());
                assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_blocking_root_acl_refuses_temporary_directories_before_either_mkdir() -> Result<()> {
        let root = tempfile::tempdir()?;
        let _clear = crate::engine::testing::ClearMacAcls::new(root.path());
        let output = open(root.path(), false)?;
        for right in ["delete_child", "add_file", "add_subdirectory"] {
            assert!(
                std::process::Command::new("/bin/chmod")
                    .args(["+a", &format!("everyone deny {right}")])
                    .arg(root.path())
                    .status()?
                    .success()
            );
            let stage = output
                .stage(&names(&["file"]))
                .err()
                .context("stage was allowed")?;
            assert!(
                stage.to_string().contains("Remove the macOS ACL denial"),
                "{stage:#}"
            );
            let probe = output
                .owner_of_a_new_directory(&output.root)
                .err()
                .context("ownership probe was allowed")?;
            assert!(
                probe.to_string().contains("Remove the macOS ACL denial"),
                "{probe:#}"
            );
            assert_eq!(output.sequence.load(Ordering::Relaxed), 0);
            assert!(std::fs::read_dir(root.path())?.next().is_none());
            assert!(
                std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(root.path())
                    .status()?
                    .success()
            );
        }
        Ok(())
    }

    /// Without `overwrite`, a file is put in place by a rename that does
    /// not replace: right after that step its temporary name is gone and it
    /// has its one name, so a restore stopped there leaves nothing that a
    /// restore run again tells as existing. So is another name of it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_put_in_place_keeps_no_temporary_name() -> Result<()> {
        use std::os::unix::fs::FileExt;

        let root = tempfile::tempdir()?;
        // Where the filesystem of the test has no such rename, the hard link
        // is the step, which another test looks at.
        let (probe, probed) = (root.path().join("probe"), root.path().join("probed"));
        std::fs::write(&probe, b"")?;
        if rustix::fs::renameat_with(
            rustix::fs::CWD,
            &probe,
            rustix::fs::CWD,
            &probed,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .is_err()
        {
            return Ok(());
        }
        std::fs::remove_file(&probed)?;
        let output = open(root.path(), false)?;
        let Stage::At(staged) = output.stage(&names(&["file"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        staged.file().write_all_at(b"restored", 0)?;
        let origin = staged.origin()?;
        let seen = watch_the_step(root.path(), &root.path().join("file"));
        assert_eq!(staged.publish(8)?, Written::Restored(8));
        let (left, links) = seen
            .take()
            .ok_or_else(|| anyhow!("publication did not reach the step"))??;
        assert_eq!((left, links), (Vec::new(), 1));

        let seen = watch_the_step(root.path(), &root.path().join("other"));
        assert_eq!(output.link(&names(&["other"]), &origin)?, Linked::Restored);
        let (left, links) = seen
            .take()
            .ok_or_else(|| anyhow!("the link did not reach the step"))??;
        assert_eq!((left, links), (Vec::new(), 2));
        assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
        Ok(())
    }

    /// Stage a file, give its name to another file, then put it in place:
    /// the step finds the name taken, and what has it is left as it is.
    fn taken_at_the_step(output: &Arc<Output>, root: &Path) -> Result<()> {
        use std::os::unix::fs::FileExt;

        let Stage::At(staged) = output.stage(&names(&["taken"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        staged.file().write_all_at(b"restored", 0)?;
        std::fs::write(root.join("taken"), b"mine")?;
        assert_eq!(staged.publish(8)?, Written::Exists);
        assert_eq!(std::fs::read(root.join("taken"))?, b"mine");
        assert_eq!(std::fs::metadata(root.join("taken"))?.nlink(), 1);
        assert_eq!(leftovers(root)?, Vec::<PathBuf>::new());
        Ok(())
    }

    /// A name taken after it was looked at and before the file is put in
    /// place is left to what took it.
    #[test]
    fn a_name_taken_before_the_step_is_left_alone() -> Result<()> {
        let root = tempfile::tempdir()?;
        taken_at_the_step(&open(root.path(), false)?, root.path())
    }

    /// Where the filesystem does not know a rename that does not replace,
    /// a file is put in place by a hard link, and its temporary name, a
    /// name more of the file until then, is removed after; a name taken
    /// before the step is left to what took it.
    #[test]
    fn without_a_rename_that_does_not_replace_a_hard_link_is_the_step() -> Result<()> {
        let root = tempfile::tempdir()?;
        let output = open(root.path(), false)?;
        output.rename_refused.store(true, Ordering::Relaxed);
        let file = root.path().join("file");
        let seen = watch_the_step(root.path(), &file);
        assert_eq!(
            output.write(&names(&["file"]), b"restored")?,
            Written::Restored(8)
        );
        let (left, links) = seen
            .take()
            .ok_or_else(|| anyhow!("publication did not reach the step"))??;
        assert_eq!((left.len(), links), (1, 2));
        assert_eq!(std::fs::read(&file)?, b"restored");
        assert_eq!(std::fs::metadata(&file)?.nlink(), 1);
        assert_eq!(leftovers(root.path())?, Vec::<PathBuf>::new());
        taken_at_the_step(&output, root.path())
    }

    #[test]
    fn a_staging_lives_while_a_file_is_in_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        for n in 0..50 {
            let name = format!("d{n}");
            output.write_staged(&names(&[name.as_str(), "f"]), b"x")?;
            assert!(
                output
                    .stagings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            );
        }
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
        Ok(())
    }

    /// A staging is left when its file is closed, not when the file is put
    /// in place: a volume that keeps an open, unlinked file under another
    /// name in its directory (NFS) empties it only then. One that cannot be
    /// removed is told at the end, and the file is restored.
    #[test]
    fn a_staging_is_left_when_its_file_is_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        let staging_of = |staged: &Staged| dir.path().join("d").join(&staged.staging.private.name);

        let Stage::At(staged) = output.stage(&names(&["d", "kept-open"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        let staging = staging_of(&staged);
        let open_file = staged.file();
        assert_eq!(staged.publish(0)?, Written::Restored(0));
        assert!(staging.exists());
        drop(open_file);
        assert!(!staging.exists());

        // What a volume keeps there until the file is closed, and never
        // lets go of here.
        let Stage::At(staged) = output.stage(&names(&["d", "with-a-stranger"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        let staging = staging_of(&staged);
        std::fs::write(staging.join(".nfs0000"), b"")?;
        assert_eq!(staged.publish(0)?, Written::Restored(0));
        let left = output.remove_stagings();
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(
            left.first().map(|(at, _)| at.as_path()),
            Some(Path::new("d"))
        );
        std::fs::remove_file(staging.join(".nfs0000"))?;
        std::fs::remove_dir(&staging)?;
        Ok(())
    }

    /// A directory on the way whose name leads to a directory this restore
    /// makes its files in (a short name on FAT) is refused, not gone into.
    #[test]
    fn a_staging_is_no_directory_on_the_way() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        let short = dir.path().join("short");
        std::fs::create_dir(&short)?;
        let identity = inode_of(&lstat(&short)?);
        output.files().staged.insert(identity);
        let Err(err) = output.write(&names(&["short", "f"]), b"x") else {
            return Err(anyhow!("wrote into a temporary directory of the restore"));
        };
        assert!(
            err.to_string()
                .contains("temporary directory of this restore"),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&short)?.count(), 0);
        Ok(())
    }

    /// A directory above what is selected is opened to its owner only when
    /// something is made in it, not when it is only gone through.
    #[test]
    fn a_directory_gone_through_is_not_opened() -> Result<()> {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let shut = dir.path().join("shut");
        std::fs::create_dir_all(shut.join("there"))?;
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o555))?;
        let me = std::fs::metadata(&shut)?;
        let attributes = recorded(0o755, me.uid(), me.gid());
        let output = open(dir.path(), true)?;

        let (_, found) =
            output.make_directory(&names(&["shut"]), &attributes, Some(OsStr::new("there")))?;
        assert!(matches!(found, Found::Existing { opened: None, .. }));
        assert_eq!(mode(&shut)?, 0o555);

        let (made, found) =
            output.make_directory(&names(&["shut"]), &attributes, Some(OsStr::new("missing")))?;
        assert!(matches!(
            found,
            Found::Existing {
                opened: Some(0o555),
                ..
            }
        ));
        assert_eq!(mode(&shut)?, 0o755);
        output.put_back_mode(&names(&["shut"]), made, 0o555)?;
        assert_eq!(mode(&shut)?, 0o555);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    /// A file is made, filled and given its attributes in a directory of
    /// the restore that nobody else may open, in the directory it is put in;
    /// nothing is left of it after.
    #[test]
    fn a_file_is_made_out_of_reach() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let output = open(dir.path(), false)?;
        let Stage::At(staged) = output.stage(&names(&["d", "f"]))? else {
            return Err(anyhow!("nothing was staged"));
        };
        let inside: Vec<std::fs::DirEntry> =
            std::fs::read_dir(dir.path().join("d"))?.collect::<std::io::Result<_>>()?;
        let [staging] = inside.as_slice() else {
            return Err(anyhow!("{} entries beside the file", inside.len()));
        };
        assert!(staging.file_type()?.is_dir());
        assert_eq!(mode(&staging.path())?, 0o700);
        assert_eq!(std::fs::read_dir(staging.path())?.count(), 1);
        staged.publish(0)?;
        assert_eq!(output.remove_stagings(), Vec::new());
        let left: Vec<OsString> = std::fs::read_dir(dir.path().join("d"))?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<_>>()?;
        assert_eq!(left, vec![OsString::from("f")]);
        Ok(())
    }

    /// A file whose name leads to a temporary file of the restore, however the
    /// filesystem compares names, fails: the temporary file is not taken for a
    /// file that exists, and it is not replaced. Here the name is the one the
    /// file's own temporary file gets, and then that of the temporary file of
    /// another writer. (The name a restore takes next is the one of the
    /// directory its file is made in, which is known as a temporary file of
    /// the restore as well.)
    #[test]
    fn a_name_that_leads_to_a_temporary_file_fails() -> Result<()> {
        for overwrite in [false, true] {
            let dir = tempfile::tempdir()?;
            let output = open(dir.path(), overwrite)?;

            let own = output.temporary_name(output.sequence.load(Ordering::Relaxed));
            let Err(err) = output.write(std::slice::from_ref(&own), b"restored") else {
                return Err(anyhow!("wrote a file over its own temporary file"));
            };
            assert!(
                err.to_string().contains("temporary file of this restore"),
                "{err:#}"
            );
            assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);

            // What another writer is writing just now.
            let other = dir.path().join("being-written");
            std::fs::write(&other, b"half of anoth")?;
            let identity = inode_of(&lstat(&other)?);
            output.files().staged.insert(identity);
            let Err(err) = output.write(&names(&["being-written"]), b"restored") else {
                return Err(anyhow!("wrote a file over the temporary file of another"));
            };
            assert!(
                err.to_string().contains("temporary file of this restore"),
                "{err:#}"
            );
            assert_eq!(std::fs::read(&other)?, b"half of anoth");
            assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
            // Once that writer is done, the name is a name like any other.
            output.files().staged.remove(&identity);
            let after = output.write(&names(&["being-written"]), b"restored")?;
            assert_eq!(after == Written::Restored(8), overwrite);
        }

        Ok(())
    }

    /// Nothing is written into a directory that is kept out of, whatever the
    /// way to it is called, and nothing is made on the way to refusing.
    #[test]
    fn a_directory_that_is_kept_out_of_is_known_by_what_it_is() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let kept = root.join("kept");
        std::fs::create_dir_all(kept.join("below"))?;
        // Another way to it than the one a file takes.
        let other_name = dir.path().join("other-name");
        std::os::unix::fs::symlink(&kept, &other_name)?;
        let options = |overwrite| OutputOptions {
            wider_modes: false,
            kept_free: Vec::new(),
            held: Vec::new(),
            overwrite,
            kept_out: vec![
                kept.clone(),
                dir.path().join("not-there"),
                // Below what is no directory: not there either.
                other_name.join("below").join("file").join("x"),
            ],
        };
        std::fs::write(kept.join("below").join("file"), b"in the backup")?;

        for overwrite in [false, true] {
            // Below a root that is above it.
            let output = Output::open(&root, options(overwrite))?;
            for way in [
                names(&["kept", "x"]),
                names(&["kept", "below", "deeper", "x"]),
            ] {
                let Err(err) = output.write(&way, b"restored") else {
                    return Err(anyhow!("wrote {way:?}"));
                };
                assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
            }
            // In its place.
            assert!(output.write(&names(&["kept"]), b"restored").is_err());
            // Next to it is fine.
            assert_eq!(
                output.write(&names(&["beside", "x"]), b"restored")?,
                Written::Restored(8)
            );
            std::fs::remove_dir_all(root.join("beside"))?;

            // As the root, or above the root: by its path, through the link,
            // and where the root is yet to be made.
            for into in [
                kept.clone(),
                other_name.clone(),
                kept.join("below"),
                kept.join("below").join("not").join("yet"),
                other_name.join("not-yet"),
            ] {
                let Err(err) = Output::open(&into, options(overwrite)).map(|_| ()) else {
                    return Err(anyhow!("opened {into:?}"));
                };
                assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
            }
        }
        // Nothing was made or written in it.
        assert_eq!(std::fs::read_dir(&kept)?.count(), 1);
        assert_eq!(std::fs::read_dir(kept.join("below"))?.count(), 1);

        Ok(())
    }

    /// A link that is kept out of is not replaced: it is how the backup gets
    /// to one of its directories. Neither is it followed.
    #[test]
    fn a_place_is_looked_up_as_it_is_staged() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(root.join("dir"))?;
        std::fs::create_dir(&elsewhere)?;
        std::fs::write(root.join("dir").join("file"), b"here")?;
        std::os::unix::fs::symlink(&elsewhere, root.join("link"))?;

        for overwrite in [false, true] {
            let output = Output::open(
                &root,
                OutputOptions {
                    wider_modes: false,
                    kept_free: Vec::new(),
                    held: Vec::new(),
                    overwrite,
                    kept_out: Vec::new(),
                },
            )?;
            // What exists is left alone only without --overwrite; what is
            // not there, below a directory that is not there either, is free
            // and nothing is made for it.
            assert_eq!(output.is_taken(&names(&["dir", "file"]))?, !overwrite);
            assert!(!output.is_taken(&names(&["new", "deeper", "file"]))?);
            assert!(!root.join("new").exists());
            // A link on the way is refused, as it is when the file is staged.
            for way in [names(&["link", "file"]), names(&["dir", "file", "x"])] {
                assert!(output.is_taken(&way).is_err(), "{way:?} {overwrite}");
                assert!(output.stage(&way).is_err(), "{way:?} {overwrite}");
            }
        }
        assert_eq!(std::fs::read_dir(&elsewhere)?.count(), 0);

        Ok(())
    }

    #[test]
    fn a_link_that_is_kept_out_of_is_not_replaced() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let store = dir.path().join("store");
        std::fs::create_dir_all(&root)?;
        std::fs::create_dir(&store)?;
        let link = root.join("to-the-store");
        std::os::unix::fs::symlink(&store, &link)?;

        for overwrite in [false, true] {
            let output = Output::open(
                &root,
                OutputOptions {
                    wider_modes: false,
                    kept_free: Vec::new(),
                    held: Vec::new(),
                    overwrite,
                    kept_out: vec![link.clone(), store.clone()],
                },
            )?;
            for way in [names(&["to-the-store"]), names(&["to-the-store", "x"])] {
                assert!(output.write(&way, b"restored").is_err(), "{way:?}");
            }
            let Err(err) = output.write(&names(&["to-the-store"]), b"restored") else {
                return Err(anyhow!("replaced the link"));
            };
            assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
            assert!(std::fs::symlink_metadata(&link)?.is_symlink());
            assert_eq!(std::fs::read_dir(&store)?.count(), 0);
            assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());
        }

        Ok(())
    }

    /// What is to be kept out of has to be known: one that cannot be looked at
    /// stops the restore, where one that is not there does not.
    /// One name to a volume that ignores case, normalization or characters
    /// it does not see, in either direction of every letter; bytes that are
    /// not text only as they are.
    #[test]
    fn names_are_compared_as_a_volume_may_take_them() {
        let same = |a: &str, b: &str| may_be_one_name(OsStr::new(a), OsStr::new(b));
        assert!(same("t.db-wal", "t.db-wal"));
        assert!(same("t.db-wal", "T.DB-WAL"));
        assert!(same("t.db-journal", "t.db-Journal"));
        // The Kelvin sign is a K, the long s an s, the sharp s two.
        assert!(same("k.db-wal", "\u{212A}.db-wal"));
        assert!(same("t.db-shm", "t.db-\u{17F}hm"));
        assert!(same("stra\u{DF}e.db-wal", "STRASSE.db-wal"));
        assert!(same("stra\u{1E9E}e.db-wal", "strasse.db-wal"));
        // A final sigma is a sigma.
        assert!(same("\u{3C3}\u{3C2}.db-wal", "\u{3A3}\u{3A3}.db-wal"));
        // Characters a volume does not see.
        assert!(same("t.db-wal", "t.db-wal\u{200C}"));
        assert!(same("t.db-wal", "\u{FEFF}t.db\u{AD}-wal"));
        // Composed and decomposed, in any case.
        assert!(same("caf\u{E9}.db-wal", "cafe\u{301}.db-wal"));
        assert!(same("caf\u{E9}.db-wal", "CAFE\u{301}.DB-WAL"));
        assert!(same("\u{212B}.db-wal", "\u{E5}.db-wal"));
        assert!(!same("t.db-wal", "t.db-wa1"));
        assert!(!same("t.db-wal", "t.db-wal "));
        assert!(!same("caf\u{E9}.db-wal", "cafe.db-wal"));
        let raw = |bytes: &[u8]| OsStr::from_bytes(bytes).to_os_string();
        assert!(may_be_one_name(&raw(b"a\xff"), &raw(b"a\xff")));
        assert!(!may_be_one_name(&raw(b"A\xff"), &raw(b"a\xff")));
    }

    /// A name kept free that is not ASCII keeps every name that ends as its
    /// ASCII end does free, for the rules of volumes beyond those known; one
    /// of ASCII alone only the names that may be it.
    #[test]
    fn a_name_that_is_not_ascii_keeps_its_ending_free() {
        let take = |kept: &str, name: &str| may_take(OsStr::new(kept), OsStr::new(name));
        // A casefolded ext4 and HFS+ take these for one, beyond `as_one_name`.
        assert!(take("a\u{345}\u{301}.db-wal", "a\u{3B9}\u{301}.db-wal"));
        assert!(take("\u{10A0}.db-wal", "\u{10D0}.db-wal"));
        assert!(take("caf\u{E9}.db-wal", "other.DB-WAL"));
        assert!(take("caf\u{E9}.db-wal", "other.db-wal\u{200C}"));
        assert!(!take("caf\u{E9}.db-wal", "other.db-wal.txt"));
        assert!(!take("caf\u{E9}.db-wal", "other.db"));
        let raw = |bytes: &[u8]| OsStr::from_bytes(bytes).to_os_string();
        assert!(may_take(
            OsStr::new("caf\u{E9}.db-wal"),
            &raw(b"\xff.DB-wal")
        ));
        // ASCII alone: only what may be the name.
        assert!(take("t.db-wal", "T.DB-WAL"));
        assert!(!take("t.db-wal", "other.db-wal"));
    }

    /// A name kept free is not given to a directory either: not to one a
    /// restored file is below, nor to one on the way to the directory to
    /// restore into.
    #[test]
    fn a_name_kept_free_is_given_to_no_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalogs = dir.path().join("catalogs");
        std::fs::create_dir(&catalogs)?;
        let options = || OutputOptions {
            wider_modes: false,
            overwrite: false,
            kept_out: Vec::new(),
            kept_free: vec![catalogs.join("t.db-journal")],
            held: Vec::new(),
        };
        let output = Output::open(dir.path(), options())?;
        let Err(err) = output.write(&names(&["catalogs", "T.DB-Journal", "inner"]), b"a") else {
            return Err(anyhow!("a directory took a name kept free"));
        };
        assert!(
            err.to_string().contains("the catalog of the backup needs"),
            "{err:#}"
        );
        let Err(err) = Output::open(
            &catalogs.join("t.db-JOURNAL\u{200C}").join("out"),
            options(),
        ) else {
            return Err(anyhow!(
                "the directory to restore into took a name kept free"
            ));
        };
        assert!(
            format!("{err:#}").contains("the catalog of the backup needs"),
            "{err:#}"
        );
        assert_eq!(std::fs::read_dir(&catalogs)?.count(), 0);
        // Elsewhere, the name is free.
        let elsewhere = dir.path().join("t.db-journal").join("out");
        Output::open(&elsewhere, options())?;
        assert!(elsewhere.is_dir());
        Ok(())
    }

    /// A name kept free is not given to a restored file in its directory,
    /// under any case, also when the directory is reached under another
    /// name; elsewhere, and other names, are restored.
    #[test]
    fn a_name_kept_free_is_kept_free_under_any_case() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("out");
        std::fs::create_dir_all(out.join("catalogs"))?;
        std::fs::create_dir_all(out.join("other"))?;
        std::os::unix::fs::symlink(out.join("catalogs"), dir.path().join("link"))?;
        let output = Output::open(
            &out,
            OutputOptions {
                wider_modes: false,
                overwrite: true,
                kept_out: Vec::new(),
                kept_free: vec![dir.path().join("link").join("t.db-wal")],
                held: Vec::new(),
            },
        )?;
        for name in ["t.db-wal", "T.DB-WAL", "t.db-Wal"] {
            let Err(err) = output.write(&names(&["catalogs", name]), b"a log") else {
                return Err(anyhow!("{name} was restored next to the catalog"));
            };
            assert!(
                err.to_string().contains("the catalog of the backup needs"),
                "{err:#}"
            );
        }
        assert_eq!(std::fs::read_dir(out.join("catalogs"))?.count(), 0);
        assert_eq!(
            output.write(&names(&["catalogs", "t.db-wal.txt"]), b"a")?,
            Written::Restored(1)
        );
        assert_eq!(
            output.write(&names(&["other", "T.DB-WAL"]), b"a")?,
            Written::Restored(1)
        );
        Ok(())
    }

    #[test]
    fn what_is_kept_out_of_has_to_be_known() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let closed = dir.path().join("closed");
        std::fs::create_dir_all(closed.join("store"))?;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))?;
        let options = || OutputOptions {
            wider_modes: false,
            kept_free: Vec::new(),
            held: Vec::new(),
            overwrite: false,
            kept_out: vec![closed.join("store")],
        };
        // Whoever may pass through every directory (root) is not kept from it.
        let hidden = std::fs::symlink_metadata(closed.join("store")).is_err();

        let opened = Output::open(&dir.path().join("out"), options()).map(|_| ());
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))?;

        if hidden {
            let Err(err) = opened else {
                return Err(anyhow!("opened without knowing what to keep out of"));
            };
            assert!(err.to_string().contains("Cannot tell what"), "{err:#}");
            assert!(!dir.path().join("out").exists());
        }
        assert!(Output::open(&dir.path().join("out"), options()).is_ok());

        Ok(())
    }

    /// A root far down is told to be inside a directory far above it, also
    /// when the way up (`../..` and so on) is longer than a path may be.
    #[test]
    fn a_deep_root_is_known_to_be_inside() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let kept = dir.path().join("kept");
        let beside = dir.path().join("beside");
        // Three bytes a level: more than the 4096 that a path may have.
        let levels = 1500;
        for top in [&kept, &beside] {
            std::fs::create_dir(top)?;
            let mut directory = open(top, false)?.root.try_clone()?;
            for _ in 0..levels {
                directory = open_directory(&directory, OsStr::new("d"))?.0;
            }

            assert_eq!(
                is_inside(&directory, &HashSet::from([inode_of(&lstat(&kept)?)]))?,
                top == &kept
            );
            // The same from the path, as far as a path goes.
            let options = OutputOptions {
                wider_modes: false,
                kept_free: Vec::new(),
                held: Vec::new(),
                overwrite: false,
                kept_out: vec![kept.clone()],
            };
            let shallow = top.join("d").join("d");
            assert_eq!(Output::open(&shallow, options).is_err(), top == &kept);

            // Taken down level by level from the top, with short paths: what
            // removes a tree afterwards need not go that deep.
            drop(directory);
            let (first, second, aside) = (top.join("d"), top.join("d").join("d"), top.join("e"));
            while second.exists() {
                std::fs::rename(&second, &aside)?;
                std::fs::remove_dir(&first)?;
                std::fs::rename(&aside, &first)?;
            }
        }

        Ok(())
    }

    /// What is neither a file nor a link is not replaced, with `overwrite`
    /// either: here a socket.
    #[test]
    fn something_that_is_no_file_is_not_replaced() -> Result<()> {
        use std::os::unix::fs::FileTypeExt;

        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&socket)?;

        let kept = open(dir.path(), false)?;
        assert_eq!(kept.write(&names(&["s"]), b"restored")?, Written::Exists);
        let replacing = open(dir.path(), true)?;
        let Err(err) = replacing.write(&names(&["s"]), b"restored") else {
            return Err(anyhow!("replaced a socket"));
        };
        assert!(
            err.to_string().contains("neither a file nor a link"),
            "{err:#}"
        );

        assert!(std::fs::symlink_metadata(&socket)?.file_type().is_socket());
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// A file that cannot be put in place leaves nothing behind.
    #[test]
    fn a_failed_write_leaves_no_temporary_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed)?;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500))?;

        let output = open(dir.path(), false)?;
        let written = output.write(&names(&["closed", "file"]), b"x");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))?;

        // Whoever may write everywhere (root) is not kept out by a mode.
        if written.is_err() {
            assert_eq!(std::fs::read_dir(&closed)?.count(), 0);
        }
        assert_eq!(leftovers(dir.path())?, Vec::<PathBuf>::new());

        Ok(())
    }

    /// The modification time of `path` itself, to the nanosecond.
    fn modified(path: &Path) -> Result<(i64, i64)> {
        let metadata = std::fs::symlink_metadata(path)?;
        Ok((metadata.mtime(), metadata.mtime_nsec()))
    }

    /// Give what is at `path` itself the modification time `seconds` and
    /// `nanoseconds`, a link without following it.
    fn date(path: &Path, seconds: i64, nanoseconds: u32) -> Result<()> {
        let at = rustix::fs::Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds.into(),
        };
        let omitted = rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &rustix::fs::Timestamps {
                last_access: omitted,
                last_modification: at,
            },
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok(())
    }

    /// What has the place of a file is a file to look at only when it is a
    /// regular file of the length on record, opened without following a link
    /// and checked to be the one that was looked at: a link put in its place
    /// in between is not followed, and another file is not taken for it. It
    /// is kept only while it is as it was when it was opened, and nothing of
    /// it is changed.
    #[test]
    fn a_file_is_examined_as_it_was_looked_at() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        std::fs::create_dir(&root)?;
        let file = root.join("file");
        std::fs::write(&file, b"content")?;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640))?;
        let output = open(&root, false)?;

        let before = (mode(&file)?, modified(&file)?);
        let Examined::File(existing) = output.examine(&names(&["file"]), 7)? else {
            return Err(anyhow!(
                "a file of the length on record is not one to look at"
            ));
        };
        assert!(output.keep(&existing)?);
        assert_eq!((mode(&file)?, modified(&file)?), before);

        // Changed once it was opened: its mode, then what its name leads to.
        let Examined::File(existing) = output.examine(&names(&["file"]), 7)? else {
            return Err(anyhow!("the file is not one to look at again"));
        };
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        assert!(!output.keep(&existing)?);
        let Examined::File(existing) = output.examine(&names(&["file"]), 7)? else {
            return Err(anyhow!("the file is not one to look at again"));
        };
        std::fs::rename(&file, root.join("aside"))?;
        std::fs::write(&file, b"content")?;
        assert!(!output.keep(&existing)?);

        // Between the look and the open, the file is moved out and a link to
        // it takes its name: the link is not followed.
        let (name, outside) = (file.clone(), dir.path().join("outside"));
        BEFORE_OPEN.with(|hook| {
            hook.set(Some(Box::new(move || {
                let _ = std::fs::rename(&name, &outside);
                let _ = std::os::unix::fs::symlink(&outside, &name);
            })));
        });
        assert!(matches!(
            output.examine(&names(&["file"]), 7)?,
            Examined::Other
        ));
        // Another file of that length takes its name: it is not the one
        // looked at.
        std::fs::remove_file(&file)?;
        std::fs::write(&file, b"content")?;
        let (name, other) = (file.clone(), dir.path().join("other"));
        std::fs::write(&other, b"content")?;
        BEFORE_OPEN.with(|hook| {
            hook.set(Some(Box::new(move || {
                let _ = std::fs::rename(&other, &name);
            })));
        });
        assert!(matches!(
            output.examine(&names(&["file"]), 7)?,
            Examined::Other
        ));

        // Another length, nothing, a directory that is not there.
        std::fs::write(root.join("longer"), b"content!")?;
        assert!(matches!(
            output.examine(&names(&["longer"]), 7)?,
            Examined::Other
        ));
        assert!(matches!(
            output.examine(&names(&["missing"]), 7)?,
            Examined::Missing
        ));
        assert!(matches!(
            output.examine(&names(&["absent", "file"]), 7)?,
            Examined::Missing
        ));
        Ok(())
    }

    /// A name kept free next to the catalog is not taken for a file that is
    /// there, whatever it holds.
    #[test]
    fn a_name_kept_free_is_not_examined() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("t.db-wal"), b"content")?;
        let output = Output::open(
            dir.path(),
            OutputOptions {
                kept_free: vec![dir.path().join("t.db-wal")],
                ..OutputOptions::default()
            },
        )?;
        assert!(output.examine(&names(&["t.db-wal"]), 7).is_err());
        Ok(())
    }

    /// A pipe where a file is recorded is not opened: it is something else.
    #[test]
    fn a_pipe_in_the_place_of_a_file_is_not_opened() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // `mkfifo`, as `mknodat` is not there on every system.
        let made = std::process::Command::new("mkfifo")
            .arg(dir.path().join("file"))
            .status()?;
        assert!(made.success());
        let output = open(dir.path(), false)?;
        assert!(matches!(
            output.examine(&names(&["file"]), 0)?,
            Examined::Other
        ));
        Ok(())
    }

    /// A link or a pipe that is there is in place only as a restore leaves
    /// it, and is left as it is: a link with the bytes on record, read from
    /// the link that was looked at, its owner and time; a pipe with its
    /// owner, mode and time. Anything else is left alone, and nothing of it,
    /// nor of what a link leads to, is changed.
    #[test]
    fn a_link_or_a_pipe_is_in_place_only_as_a_restore_leaves_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"x")?;
        let root = dir.path().join("root");
        std::fs::create_dir(&root)?;
        let at = root.join("link");
        std::os::unix::fs::symlink(&outside, &at)?;
        std::os::unix::fs::symlink("elsewhere", root.join("other"))?;
        let outside_before = (mode(&outside)?, modified(&outside)?);
        let output = open(&root, false)?;
        let me = std::fs::metadata(&outside)?;
        let mine = recorded(0o640, me.uid(), me.gid());
        let link = Special::Symlink(outside.clone());

        // Not the time on record: left alone.
        let before = modified(&at)?;
        let (made, _) = output.make_special(&names(&["link"]), &link, &mine, false)?;
        assert_eq!(made, Made::Exists);
        assert_eq!(modified(&at)?, before);
        date(&at, 1_600_000_000, 5)?;
        let (made, _) = output.make_special(&names(&["link"]), &link, &mine, false)?;
        assert_eq!(made, Made::InPlace);
        assert_eq!(modified(&at)?, (1_600_000_000, 5));
        let (made, _) = output.make_special(&names(&["other"]), &link, &mine, false)?;
        assert_eq!(made, Made::Exists);
        assert_eq!(
            std::fs::read_link(root.join("other"))?,
            Path::new("elsewhere")
        );
        // Read, and then another link (other bytes, the time on record)
        // takes its name: the bytes read are not that link's.
        let name = at.clone();
        AFTER_READ_LINK.with(|hook| {
            hook.set(Some(Box::new(move || {
                let _ = std::fs::remove_file(&name);
                let _ = std::os::unix::fs::symlink("elsewhere", &name);
                let _ = date(&name, 1_600_000_000, 5);
            })));
        });
        let (made, _) = output.make_special(&names(&["link"]), &link, &mine, false)?;
        assert_eq!(made, Made::Exists);
        assert_eq!(outside_before, (mode(&outside)?, modified(&outside)?));

        if !cfg!(target_vendor = "apple") {
            let pipe = root.join("pipe");
            let made = std::process::Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(&pipe)
                .status()?;
            assert!(made.success());
            date(&pipe, 1_600_000_000, 5)?;
            let (made, _) = output.make_special(&names(&["pipe"]), &Special::Fifo, &mine, false)?;
            assert_eq!(made, Made::Exists);
            assert_eq!(mode(&pipe)?, 0o600);
            std::fs::set_permissions(&pipe, std::fs::Permissions::from_mode(0o640))?;
            let made = output.make_special(&names(&["pipe"]), &Special::Fifo, &mine, false)?;
            assert_eq!(made, (Made::InPlace, Given::Whole));
            assert_eq!(
                (mode(&pipe)?, modified(&pipe)?),
                (0o640, (1_600_000_000, 5))
            );
        }
        Ok(())
    }

    /// A link that is there with the bytes on record, given to another file
    /// once it was read (a name of a file outside): nothing is given to
    /// that file, and the link is not in place.
    #[test]
    fn a_link_swapped_after_its_check_gives_nothing_its_attributes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"x")?;
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600))?;
        let root = dir.path().join("root");
        std::fs::create_dir(&root)?;
        let at = root.join("link");
        std::os::unix::fs::symlink("target", &at)?;
        date(&at, 1_600_000_000, 5)?;
        let me = std::fs::metadata(&outside)?;
        let as_root = rustix::process::geteuid().is_root();
        let attributes = recorded(0o777, me.uid(), me.gid());
        let before = (mode(&outside)?, modified(&outside)?, me.uid());
        let output = open(&root, false)?;
        let (from, spare, to) = (outside.clone(), dir.path().join("spare"), at.clone());
        AFTER_READ_LINK.with(|hook| {
            hook.set(Some(Box::new(move || {
                let _ = std::fs::hard_link(&from, &spare);
                let _ = std::fs::rename(&spare, &to);
            })));
        });
        let made = output.make_special(
            &names(&["link"]),
            &Special::Symlink(PathBuf::from("target")),
            &attributes,
            as_root,
        )?;
        assert_eq!(made.0, Made::Exists);
        let after = std::fs::metadata(&outside)?;
        assert_eq!((mode(&outside)?, modified(&outside)?, after.uid()), before);
        Ok(())
    }

    #[test]
    fn a_substituted_staged_link_gives_nothing_to_the_substitute_or_its_target() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("target");
        std::fs::write(&target, b"x")?;
        let before = modified(&target)?;
        let wanted = recorded(
            0o777,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        let output = open(root.path(), false)?;
        let staged_name = Arc::new(Mutex::new(None));
        let result = staged_name.clone();
        let victim = target.clone();
        let root_path = root.path().to_path_buf();
        BEFORE_LINK_METADATA.with(|hook| {
            hook.set(Some(Box::new(move || {
                let swap = || -> Result<PathBuf> {
                    let stage = leftovers(&root_path)?.pop().context("missing stage")?;
                    let name = stage.join(PRIVATE_ENTRY);
                    std::fs::rename(&name, stage.join("original"))?;
                    // A hard link makes an accidental metadata write observable
                    // on a file outside the stage, even with no-follow operations.
                    std::fs::hard_link(&victim, &name)?;
                    Ok(stage)
                };
                *result.lock().unwrap_or_else(PoisonError::into_inner) = Some(swap());
            })));
        });
        let failed = output.make_special(
            &names(&["link"]),
            &Special::Symlink(target.clone()),
            &wanted,
            false,
        );
        let stage = staged_name
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .context("missing substituted name")??;
        std::fs::remove_dir_all(stage)?;
        assert_eq!(modified(&target)?, before);
        assert!(failed.is_err());
        assert!(!root.path().join("link").exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_capability_is_replayed_after_chown() -> Result<()> {
        use crate::utils::attributes::{CAPABILITY_NAME, test_set_native};
        use rustix::fs::{fgetxattr, fremovexattr};
        if !rustix::process::geteuid().is_root()
            || !std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|map| {
                let mut fields = map.split_whitespace();
                fields.next() == Some("0")
                    && fields.next().is_some_and(|outside| outside != "0")
                    && fields.next() == Some("1")
            })
        {
            eprintln!(
                "Skipped native file capabilities: requires root mapped from an unprivileged user."
            );
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let output = open(root.path(), false)?;
        let Stage::At(stage) = output.stage(&names(&["program"]))? else {
            anyhow::bail!("could not stage the test file");
        };
        let wanted = recorded(
            0o750,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        set_mode(&stage.file, wanted.mode)?;
        let cap = metadata::test_capability_value();
        if let Err(err) = test_set_native(stage.file.as_fd(), CAPABILITY_NAME, &cap)
            && matches!(
                err.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
            )
        {
            eprintln!(
                "Skipped native file capabilities: the test filesystem refused the attribute."
            );
            return Ok(());
        }
        fremovexattr(stage.file.as_fd(), CAPABILITY_NAME)?;
        FORCE_STAGE_CHOWN.with(|force| force.set(true));
        let saved = Metadata::test_capability(&cap)?;
        let (written, _, _, _) = stage.publish_metadata(0, &wanted, true, &saved)?;
        assert_eq!(written, Written::Restored(0));
        let file = File::open(root.path().join("program"))?;
        let mut actual = [0; 32];
        let size = fgetxattr(&file, CAPABILITY_NAME, &mut actual)?;
        assert_eq!(actual.get(..size), Some(cap.as_slice()));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_repeat_unprivileged_restore_ignores_capabilities_it_cannot_give() -> Result<()> {
        if rustix::process::geteuid().is_root() {
            eprintln!(
                "Skipped unprivileged file capability comparison: requires an ordinary user."
            );
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let output = open(root.path(), false)?;
        let path = Path::new("/program");
        let names = names(&["program"]);
        let Stage::At(stage) = output.stage(&names)? else {
            anyhow::bail!("could not stage the test file");
        };
        let wanted = recorded(
            0o640,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        let saved = Metadata::test_capability(&metadata::test_capability_value())?;
        let (written, _, problems, _) = stage.publish_metadata(0, &wanted, false, &saved)?;
        assert_eq!(written, Written::Restored(0));
        let notices = metadata::Notices::default();
        notices.note(path, problems);
        assert_eq!(notices.warnings().len(), 1);
        assert!(notices.warnings().join("").contains("file capabilities"));
        drop(output);
        let repeat = open(root.path(), false)?;
        let Examined::File(existing) = repeat.examine(&names, 0)? else {
            anyhow::bail!("could not examine the placed file");
        };
        let (same, repeat) = existing.compare_metadata(&wanted, false, &saved);
        assert!(same && !repeat.differs());
        let notices = metadata::Notices::default();
        notices.note(path, repeat);
        assert_eq!(notices.warnings(), Vec::<String>::new());
        Ok(())
    }

    /// What is as a restore leaves it is told by its owner (the restorer's;
    /// for root, the one on record), its group (the one on record where it
    /// may be given), its mode (but a link's) and its time to the
    /// nanosecond. A directory is the restorer's own by its owner alone.
    #[test]
    fn what_is_as_restored_is_told_by_its_owner_mode_and_time() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("file");
        std::fs::write(&path, b"x")?;
        let file = File::open(&path)?;
        set_file_group(&file)?;
        let me = file.metadata()?;
        let as_root = rustix::process::geteuid().is_root();
        let mine = recorded(0o640, me.uid(), me.gid());
        apply(&file, &mine, as_root)?;
        let stat = rustix::fs::stat(&path)?;
        assert!(as_restored(&stat, &mine, as_root, true));
        assert!(is_own(&stat, &mine));
        let later = Attributes {
            mtime_nsec: 6,
            ..mine
        };
        assert!(!as_restored(&stat, &later, as_root, true));
        let wider = recorded(0o644, me.uid(), me.gid());
        assert!(!as_restored(&stat, &wider, as_root, true));
        // The mode of a link gives no access.
        assert!(as_restored(&stat, &wider, as_root, false));

        // Of another owner, with the mode a restore gives it: not the
        // restorer's, nor the one on record.
        let mut theirs = stat;
        theirs.st_uid = stat.st_uid.wrapping_add(1);
        assert!(!as_restored(&theirs, &mine, as_root, true));
        assert!(!is_own(&theirs, &mine));
        // Of another group, with the mode a restore gives it there: the
        // restorer is of the group on record, which a restore gives.
        let mut other_group = stat;
        other_group.st_gid = stat.st_gid.wrapping_add(1);
        other_group.st_mode = (stat.st_mode & !0o7777) | 0o600;
        assert!(!as_restored(&other_group, &mine, as_root, true));
        // Root gives the owner on record: one that is not it is not as
        // restored, though it is root's own directory.
        if as_root {
            let recorded_other = recorded(0o640, me.uid().wrapping_add(1), me.gid());
            assert!(!as_restored(&stat, &recorded_other, true, true));
            assert!(is_own(&stat, &recorded_other));
        }
        Ok(())
    }

    /// A directory that was there and is swapped for a link before it is
    /// settled is not settled, and what the link leads to keeps its own.
    #[test]
    fn a_directory_swapped_for_a_link_is_not_settled() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside)?;
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o750))?;
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("d"))?;
        let output = open(&root, false)?;
        let me = std::fs::metadata(&outside)?;
        let attributes = recorded(0o705, me.uid(), me.gid());
        let (made, found) = output.make_directory(&names(&["d"]), &attributes, None)?;
        assert!(matches!(found, Found::Existing { .. }), "{found:?}");
        let before = modified(&outside)?;

        std::fs::rename(root.join("d"), dir.path().join("moved"))?;
        std::os::unix::fs::symlink(&outside, root.join("d"))?;
        assert!(
            output
                .settle_directory(&names(&["d"]), made, &attributes, false)
                .is_err()
        );
        assert_eq!(mode(&outside)?, 0o750);
        assert_eq!(modified(&outside)?, before);
        Ok(())
    }

    /// Only a name a restore makes is one of its temporary directories.
    #[test]
    fn a_temporary_name_is_told_by_its_form() {
        let made = format!("{TEMPORARY_PREFIX}{:032x}.12.tmp", u128::MAX);
        assert!(is_temporary_name(OsStr::new(&made)));
        for name in [
            format!("{TEMPORARY_PREFIX}{:031x}.1.tmp", 1),
            format!("{TEMPORARY_PREFIX}{:032X}.1.tmp", u128::MAX),
            format!("{TEMPORARY_PREFIX}{:032x}..tmp", 1),
            format!("{TEMPORARY_PREFIX}{:032x}.1.tmp.old", 1),
            "notes.txt".to_string(),
        ] {
            assert!(!is_temporary_name(OsStr::new(&name)), "{name}");
        }
    }
}
#[cfg(target_os = "linux")]
#[test]
fn staging_and_new_directories_do_not_keep_the_targets_inherited_acl() -> Result<()> {
    use crate::{
        engine::restore::tests::extended::named_acl,
        utils::attributes::restore::{DEFAULT, Slot, acl_absent},
    };
    let dir = tempfile::tempdir()?;
    let into = File::open(dir.path())?;
    rustix::fs::fsetxattr(
        &into,
        DEFAULT,
        &named_acl(7),
        rustix::fs::XattrFlags::empty(),
    )?;
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let Stage::At(direct) = output.stage(&[OsString::from("file")])? else {
        anyhow::bail!("no stage");
    };
    for acl in [Slot::Access, Slot::Default] {
        assert!(acl_absent(direct.staging.private.fd.as_fd(), acl));
    }
    let Stage::At(nested) = output.stage(&[OsString::from("new"), OsString::from("file")])? else {
        anyhow::bail!("no nested stage");
    };
    for acl in [Slot::Access, Slot::Default] {
        assert!(acl_absent(nested.directory.as_fd(), acl));
    }
    assert!(!acl_absent(into.as_fd(), Slot::Default));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn a_staged_file_has_no_inherited_access_acl_when_its_mode_is_given() -> Result<()> {
    use crate::{
        engine::restore::tests::extended::named_acl,
        utils::attributes::restore::{ACCESS, Slot, acl_absent},
    };
    let dir = tempfile::tempdir()?;
    let output = Output::open(dir.path(), OutputOptions::default())?;
    let Stage::At(staged) = output.stage(&[OsString::from("file")])? else {
        anyhow::bail!("no stage");
    };
    let file = staged.file();
    rustix::fs::fsetxattr(
        &**file,
        ACCESS,
        &named_acl(6),
        rustix::fs::XattrFlags::empty(),
    )?;
    let stat = fstat(&**file)?;
    let wanted = Attributes {
        mode: 0o644,
        uid: stat.st_uid,
        gid: stat.st_gid,
        ..Attributes::default()
    };
    staged.apply_metadata(&wanted, false, &Metadata::default())?;
    assert!(acl_absent(file.as_fd(), Slot::Access));
    assert_eq!(permissions_of(&fstat(&**file)?), 0o644);
    Ok(())
}
