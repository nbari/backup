//! One atomically replaced file per marker. A receipt is the last state of
//! that file, not a timestamp shared with the other members of the cohort.

use super::super::{CANARY_LEN, read_journal};
use crate::{
    storage::s3::canary::{Binding, Sample},
    utils::format::{escaped_path, escaped_text},
};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const MAGIC: &[u8] = b"backup-version-canary-1\n";
const LIMIT: u64 = 128 * 1024;
const LIFE: Duration = Duration::from_hours(48);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) enum Send {
    Create,
    Challenge,
    Initiate,
    Complete(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) enum Phase {
    Intended,
    Sending(Send),
    Reconcile,
    Created,
    Challenged,
    Started(String),
    Proved(String),
    Ready,
    Bound {
        id: String,
        wait: Option<SystemTime>,
        dispatched: bool,
    },
    Receipt {
        id: String,
        at: SystemTime,
    },
    Rejected,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub marker: [u8; 16],
    pub cohort: [u8; 32],
    pub binding: Binding,
    pub name: String,
    // Random bytes are also the attempt nonce; the name commits to them.
    pub bytes: [u8; CANARY_LEN],
    pub created: Option<String>,
    pub dates: Vec<i64>,
    pub late: Option<SystemTime>,
    pub phase: Phase,
}

impl Record {
    pub fn valid(&self, now: SystemTime) -> bool {
        matches!(self.phase, Phase::Receipt { at, .. }
            if now.duration_since(at).is_ok_and(|age| age < LIFE))
    }

    pub fn report(&self) -> String {
        format!(
            "Canary at {} {}, phase {:?}, created version {:?}",
            escaped_text(&self.binding.place),
            escaped_text(&self.name),
            self.phase,
            self.created
        )
    }

    pub fn manual(&self, path: &Path) -> String {
        format!(
            "{}. No command can retire this journal yet. Inspect versions and uploads off-host, \
             wait out locks and clean only verified canary versions and uploads. After confirming \
             absence, remove only {} by hand while holding the backup's writer lock",
            self.report(),
            escaped_path(path)
        )
    }
}

pub(super) struct Journal<'a> {
    pub path: PathBuf,
    pub dir: &'a File,
}

// Under the writer lock no NamedTempFile can still be awaiting persist.
pub(super) fn remove_temporaries(dir: &File) -> Result<()> {
    use rustix::fs::{AtFlags, Dir, FileType, fsync, statat, unlinkat};

    let mut removed = false;
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes().starts_with(b".tmp") {
            let stat = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
                unlinkat(dir, name, AtFlags::empty())?;
                removed = true;
            }
        }
    }
    if removed {
        fsync(dir)?;
    }
    Ok(())
}

pub(super) fn check_abandoned(staging: &Path, dir: &File, markers: &[[u8; 16]]) -> Result<()> {
    for entry in std::fs::read_dir(staging)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let mut marker = [0; 16];
        if hex::decode_to_slice(name, &mut marker).is_ok()
            && markers.binary_search(&marker).is_err()
        {
            let journal = Journal { path, dir };
            if let Some(old) = journal.read()? {
                ensure!(
                    matches!(old.phase, Phase::Receipt { .. }),
                    "Abandoned: {}",
                    old.manual(&journal.path)
                );
            }
        }
    }
    Ok(())
}

impl Journal<'_> {
    pub fn read(&self) -> Result<Option<Record>> {
        let file = match open(
            &self.path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= LIMIT,
            "invalid canary journal"
        );
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        let invalid = || {
            anyhow::anyhow!(
                "Unreadable canary journal {}; inspect manually",
                escaped_path(&self.path)
            )
        };
        let body = bytes.strip_prefix(MAGIC).ok_or_else(invalid)?;
        let (sum, json) = body.split_at_checked(32).ok_or_else(invalid)?;
        ensure!(blake3::hash(json).as_bytes() == sum, invalid());
        let record: Record = serde_json::from_slice(json).map_err(|_| invalid())?;
        ensure!(
            self.path.file_name() == Some(hex::encode(record.marker).as_ref()),
            invalid()
        );
        Ok(Some(record))
    }

    pub fn save(&self, record: &Record, new: bool) -> Result<()> {
        let mut staged = tempfile::NamedTempFile::new_in(
            self.path.parent().context("missing journal directory")?,
        )?;
        let json = serde_json::to_vec(record)?;
        staged.write_all(MAGIC)?;
        staged.write_all(blake3::hash(&json).as_bytes())?;
        staged.write_all(&json)?;
        ensure!(
            staged.as_file().metadata()?.len() <= LIMIT,
            "canary journal full"
        );
        staged.as_file().sync_all()?;
        if new {
            staged.persist_noclobber(&self.path).map_err(|e| e.error)?;
        } else {
            staged.persist(&self.path).map_err(|e| e.error)?;
        }
        rustix::fs::fsync(self.dir)?;
        #[cfg(test)]
        super::STOP
            .try_with(|stop| stop(&record.phase))
            .unwrap_or(Ok(()))?;
        Ok(())
    }

    pub fn refuse_key_only(&self, sample: &Sample) -> Result<()> {
        if let Ok(Some(old)) = read_journal(&self.path, true) {
            bail!(
                "Key-only canary at {} {}, phase {:?}, no version ID recorded. \
                 Inspect versions and uploads manually; never resume as a versioned delete",
                sample.binding.place,
                sample.store.name(&old.key()),
                old.state
            );
        }
        Ok(())
    }
}
