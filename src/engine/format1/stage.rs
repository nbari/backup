//! Private, synced publication input kept across process exits.

use std::{
    collections::HashSet,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{
        DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
    },
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fchmod, fstat, open, openat, statat, unlinkat},
    io::Errno,
};

use crate::{
    db::sqlite::{
        format1::publications::RecordedHead,
        images::{Baseline, BaselineBinding, CheckedPublication},
    },
    format1::{
        head::{self, Authority, Operation, SealedHead, SelectedHead},
        manifest::Manifest,
        marker::Marker,
        object_name::HeadName,
        text::WriterCredential,
    },
    storage::spool::{Scratch, Spooled},
    utils::{format::escaped_path, hash::BlobDigest},
};

pub(in crate::engine) const PREFIX: &str = ".format1-publication-";
const ATTEMPT: &str = "stage-";
const MANIFEST: &str = "manifest";
const BASELINE: &str = "baseline";
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) struct Staged {
    directory: tempfile::TempDir,
    pub head: SealedHead,
    pub manifest: crate::format1::manifest::ManifestExtent,
    pub baseline: blake3::Hash,
    pub pieces: Vec<(BlobDigest, bool)>,
}

impl Staged {
    pub(super) fn new(
        base: &Path,
        mut publication: CheckedPublication,
        head: SealedHead,
    ) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(ATTEMPT)
            .rand_bytes(6)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(base)?;
        let dir = directory.path();
        let baseline = publication.baseline().export()?;
        save(&dir.join(BASELINE), |file| baseline.write(file))?;
        save(&dir.join(MANIFEST), |file| {
            publication.encode_manifest(file)
        })?;
        let mut staged = std::collections::BTreeSet::new();
        for piece in publication.pieces() {
            let digest = piece.digest();
            save(&piece_path(dir, digest), |file| piece.encode(file))?;
            staged.insert(digest.hash);
        }
        let maps = publication.maps();
        let pieces = [maps.names(), maps.content()]
            .into_iter()
            .flat_map(crate::format1::page_map::PageMap::pieces)
            .map(|piece| {
                let digest = BlobDigest {
                    hash: *piece.hash().as_bytes(),
                    len: piece.length(),
                };
                (digest, staged.contains(&digest.hash))
            })
            .collect();
        crate::utils::durability::sync(File::open(dir)?)?;
        crate::utils::durability::sync(File::open(base)?)?;
        Ok(Self {
            directory,
            head,
            manifest: publication.manifest().extent(),
            baseline: baseline.commitment(),
            pieces,
        })
    }

    pub(super) fn name(&self) -> Result<&str> {
        self.directory
            .path()
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .context("Invalid publication staging name")
    }

    pub(super) fn keep(self) {
        let _ = self.directory.keep();
    }
}

pub(in crate::engine) fn directory(catalog: &Path) -> Result<PathBuf> {
    let mut name = OsString::from(PREFIX);
    name.push(catalog.file_name().context("Catalog has no file name")?);
    Ok(catalog.with_file_name(name))
}

pub(super) fn prepare(base: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(base) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    open_private(base)?;
    crate::utils::durability::sync(File::open(
        base.parent().context("Private directory has no parent")?,
    )?)?;
    Ok(())
}

/// Open a private directory of this user, or nothing where there is none. A
/// copy to another machine can lose its mode, which is given back. What is in
/// it is private by itself, or is checked before use.
fn open_private(base: &Path) -> Result<Option<OwnedFd>> {
    let directory = match open(base, DIRECTORY, Mode::empty()) {
        Ok(directory) => directory,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error).with_context(|| not_private(base)),
    };
    if !private(&directory)? {
        ensure!(ours(&fstat(&directory)?), not_private(base));
        fchmod(&directory, Mode::RWXU).with_context(|| not_private(base))?;
    }
    Ok(Some(directory))
}

fn attempt_name(name: &str) -> bool {
    name.strip_prefix(ATTEMPT).is_some_and(|suffix| {
        suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn private_directory(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode().trailing_zeros() >= 6,
        not_private(path)
    );
    Ok(())
}

fn not_private(path: &Path) -> String {
    format!(
        "{} is not a private directory of this user",
        escaped_path(path)
    )
}

pub(super) fn path(base: &Path, name: &str) -> Result<PathBuf> {
    ensure!(attempt_name(name), "Invalid publication staging name");
    private_directory(base)?;
    let path = base.join(name);
    private_directory(&path)?;
    Ok(path)
}

pub(super) fn sweep(base: &Path, keep: &HashSet<String>) -> Result<()> {
    let Some(directory) = open_private(base)? else {
        return Ok(());
    };
    for entry in Dir::read_from(&directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Ok(text) = name.to_str()
            && attempt_name(text)
            && !keep.contains(text)
        {
            let attempt = match openat(&directory, name, DIRECTORY, Mode::empty()) {
                Ok(attempt) => attempt,
                // FreeBSD calls a link `EMLINK`.
                Err(Errno::NOTDIR | Errno::LOOP | Errno::MLINK | Errno::NOENT) => continue,
                Err(error) => return Err(error.into()),
            };
            if private(&attempt)? && remove_staged_files(&attempt)? {
                unlinkat(&directory, name, AtFlags::REMOVEDIR)?;
            }
        }
    }
    Ok(())
}

fn private(dir: &OwnedFd) -> Result<bool> {
    let stat = fstat(dir)?;
    Ok(stat.st_mode.trailing_zeros() >= 6 && ours(&stat))
}

fn ours(stat: &rustix::fs::Stat) -> bool {
    stat.st_uid == rustix::process::geteuid().as_raw()
}

fn remove_staged_files(attempt: &OwnedFd) -> Result<bool> {
    let mut entries = Dir::read_from(attempt)?;
    for entry in &mut entries {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let owned = name.to_str().is_ok_and(|name| {
            matches!(name, BASELINE | MANIFEST)
                || name.strip_prefix("piece-").is_some_and(|hex| {
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
        });
        if !owned
            || FileType::from_raw_mode(statat(attempt, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode)
                != FileType::RegularFile
        {
            return Ok(false);
        }
    }
    entries.rewind();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if !matches!(name.to_bytes(), b"." | b"..") {
            unlinkat(attempt, name, AtFlags::empty())?;
        }
    }
    Ok(true)
}

pub(super) fn piece_path(dir: &Path, digest: BlobDigest) -> PathBuf {
    dir.join(format!("piece-{}", hex::encode(digest.hash)))
}

pub(super) fn manifest_blob(dir: &Path, head: &RecordedHead, scratch: &Scratch) -> Result<Spooled> {
    load(
        &dir.join(MANIFEST),
        BlobDigest {
            hash: *head.manifest.hash().as_bytes(),
            len: head.manifest.length(),
        },
        scratch,
    )
}

pub(super) fn load(path: &Path, digest: BlobDigest, scratch: &Scratch) -> Result<Spooled> {
    let mut file = private_file(path)?;
    ensure!(
        file.metadata()?.len() == digest.len,
        "Staged publication object has the wrong length"
    );
    let mut spool = scratch.spool();
    io::copy(
        &mut Read::by_ref(&mut file).take(digest.len + 1),
        &mut spool,
    )?;
    let blob = spool.finish();
    ensure!(
        blob.digest() == digest,
        "Staged publication object has the wrong bytes"
    );
    Ok(blob)
}

pub(super) fn selected<'a>(
    head: &'a RecordedHead,
    marker: &Marker,
    authority: Authority<'_>,
) -> Result<SelectedHead<'a>> {
    let bytes = head
        .head
        .as_deref()
        .context("Stored head bytes are missing")?;
    ensure!(
        blake3::hash(bytes) == head.hash,
        "Stored head has the wrong bytes"
    );
    let name = HeadName::new(head.term, &head.salt, head.generation);
    let inspected = head::inspect(
        bytes,
        &name.to_string(),
        marker,
        authority,
        Operation::Strict,
    );
    let admitted = inspected.admission?.require_clean()?;
    ensure!(
        admitted.binding().epoch == head.epoch
            && admitted.manifest_extent().hash() == head.manifest.hash()
            && admitted.manifest_extent().length() == head.manifest.length(),
        "Stored head has the wrong manifest binding",
    );
    Ok(SelectedHead::from_selected(
        bytes,
        &name.to_string(),
        marker,
        (),
    )?)
}

pub(super) fn baseline(
    base: &Path,
    head: &RecordedHead,
    marker: &Marker,
    writer: &WriterCredential,
    scratch: &Scratch,
) -> Option<Baseline> {
    if head.term != writer.term() || &head.salt != writer.certificate().salt() {
        return None;
    }
    let selected = selected(head, marker, Authority::Writer(writer)).ok()?;
    let admitted = selected.admitted();
    let binding = BaselineBinding {
        backup: *admitted.backup(),
        manifest: admitted.binding(),
        term_salt: *admitted.term_salt(),
        extent: admitted.manifest_extent(),
    };
    let dir = path(base, head.stage.as_deref()?).ok()?;
    let file = private_file(&dir.join(BASELINE)).ok()?;
    let baseline = Baseline::read(binding, head.baseline_hash?, file).ok()??;
    let sealed = manifest_blob(&dir, head, scratch).ok()?;
    let manifest = Manifest::from_spooled(&sealed, &selected).ok()?;
    let maps = manifest.open_as_writer(writer, scratch.directory()).ok()?;
    baseline.matches_maps(&maps).then_some(baseline)
}

fn save(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    write(&mut file)?;
    Ok(crate::utils::durability::sync(&file)?)
}

fn private_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.mode().trailing_zeros() < 6 || metadata.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
