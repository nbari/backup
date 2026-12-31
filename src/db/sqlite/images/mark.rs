use std::{
    fs, io,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::Path,
};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension as _, params};

pub(in crate::db::sqlite) const SCHEMA: &str = "
    CREATE TABLE ImageMark (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        revision INTEGER NOT NULL CHECK (revision > 0),
        rebuilt_revision INTEGER CHECK (rebuilt_revision > 0 AND rebuilt_revision <= revision),
        rebuild_id BLOB CHECK (length(rebuild_id) = 16),
        backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
        floors BLOB NOT NULL,
        names_len INTEGER CHECK (names_len > 0),
        names_digest BLOB CHECK (length(names_digest) = 32),
        content_len INTEGER CHECK (content_len > 0),
        content_digest BLOB CHECK (length(content_digest) = 32),
        checked_at INTEGER,
        checked_hash BLOB CHECK (length(checked_hash) = 32),
        names_private_expired_at INTEGER,
        content_private_expired_at INTEGER,
        CHECK ((checked_hash IS NULL) = (checked_at IS NULL)),
        CHECK (checked_at IS NOT NULL OR (names_private_expired_at IS NULL AND content_private_expired_at IS NULL)),
        CHECK ((rebuilt_revision IS NULL) = (rebuild_id IS NULL)),
        CHECK (checked_at IS NULL OR rebuilt_revision IS NOT NULL),
        CHECK ((checked_at IS NULL) = (names_len IS NULL)),
        CHECK ((names_len IS NULL) = (names_digest IS NULL)),
        CHECK ((names_len IS NULL) = (content_len IS NULL)),
        CHECK ((names_len IS NULL) = (content_digest IS NULL))
    ) STRICT;";

#[derive(Default)]
pub(super) struct Floors(Vec<u8>);

impl Floors {
    pub fn push(&mut self, number: i64) {
        self.0.extend(number.to_be_bytes());
    }

    fn at_least(&self, previous: &[u8]) -> bool {
        previous.is_empty()
            || (self.0.len() == previous.len()
                && self
                    .0
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .zip(previous.as_chunks::<8>().0)
                    .all(|(a, b)| i64::from_be_bytes(*a) >= i64::from_be_bytes(*b)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Fingerprint {
    pub length: i64,
    pub digest: [u8; 32],
}

pub(super) fn fingerprint(path: &Path) -> io::Result<Fingerprint> {
    let (mut file, length) = open_image(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    Ok(Fingerprint {
        length: i64::try_from(length).map_err(io::Error::other)?,
        digest: *hasher.finalize().as_bytes(),
    })
}

pub(super) fn open_image(path: &Path) -> io::Result<(fs::File, u64)> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((file, meta.len()))
}

pub(super) struct Mark {
    pub revision: i64,
    checked: Option<([Fingerprint; 2], Revision)>,
}

#[derive(Clone, Copy)]
pub(super) struct Rebuild {
    pub revision: i64,
    pub id: [u8; 16],
}

impl Rebuild {
    // A missing mark can restart the revision counter. Its next rebuild
    // gets a new identity even if it produces byte-identical images.
    fn new(revision: i64) -> Result<Self> {
        let mut id = [0; 16];
        getrandom::fill(&mut id)
            .map_err(|_| super::local_failure("draw image rebuild identity"))?;
        Ok(Self { revision, id })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Revision {
    pub number: i64,
    pub rebuild: Rebuild,
    pub private_expiry: [Option<i64>; 2],
}

impl Revision {
    fn check(self, backup_id: &[u8; 32], now: i64, files: [Fingerprint; 2]) -> [u8; 32] {
        let mut hash = blake3::Hasher::new();
        hash.update(backup_id)
            .update(&self.number.to_be_bytes())
            .update(&self.rebuild.revision.to_be_bytes())
            .update(&self.rebuild.id)
            .update(&now.to_be_bytes());
        for file in files {
            hash.update(&file.length.to_be_bytes()).update(&file.digest);
        }
        for expiry in self.private_expiry {
            hash.update(&[u8::from(expiry.is_some())])
                .update(&expiry.unwrap_or_default().to_be_bytes());
        }
        *hash.finalize().as_bytes()
    }
}

impl Mark {
    pub fn begin(
        db: &mut Connection,
        backup_id: &[u8; 32],
        before_commit: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (previous, checked) = tx.query_row(
            "SELECT revision,backup_id,checked_at,names_len,names_digest,content_len,content_digest,
                    rebuilt_revision,rebuild_id,checked_hash,names_private_expired_at,
                    content_private_expired_at FROM ImageMark WHERE one=1",
            [], |row| {
                let revision = row.get::<_, i64>(0)?;
                Ok((revision, read_checked(row, revision, backup_id)))
            },
        ).optional()?.unwrap_or_default();
        let revision = previous
            .max(0)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Image revision exhausted."))?;
        tx.execute(
            "INSERT INTO ImageMark(one,revision,backup_id,floors) VALUES(1,?1,?2,x'')
             ON CONFLICT(one) DO UPDATE SET revision=excluded.revision,backup_id=excluded.backup_id,checked_at=NULL,
              names_len=NULL,names_digest=NULL,content_len=NULL,content_digest=NULL,checked_hash=NULL,
              names_private_expired_at=NULL,content_private_expired_at=NULL,
              rebuilt_revision=CASE WHEN rebuilt_revision BETWEEN 1 AND ?1 AND length(rebuild_id)=16 THEN rebuilt_revision END,
              rebuild_id=CASE WHEN rebuilt_revision BETWEEN 1 AND ?1 AND length(rebuild_id)=16 THEN rebuild_id END",
            params![revision, backup_id],
        )?;
        before_commit(&tx)?;
        tx.commit()?;
        Ok(Self { revision, checked })
    }

    pub fn files(&self) -> Option<[Fingerprint; 2]> {
        self.checked.map(|(files, _)| files)
    }

    pub fn private_expiry(&self) -> [Option<i64>; 2] {
        self.checked
            .map_or([None; 2], |(_, revision)| revision.private_expiry)
    }

    pub fn checked_revision(
        &self,
        replaced: [bool; 2],
        private_expiry: [Option<i64>; 2],
    ) -> Result<Revision> {
        let rebuild = match self.checked {
            Some((_, revision)) if !replaced.contains(&true) => revision.rebuild,
            _ => Rebuild::new(self.revision)?,
        };
        Ok(Revision {
            number: self.revision,
            rebuild,
            private_expiry,
        })
    }

    pub fn check_floors(db: &Connection, floors: &Floors) -> Result<()> {
        let old: Vec<u8> =
            db.query_one("SELECT floors FROM ImageMark WHERE one=1", [], |r| r.get(0))?;
        ensure!(
            floors.at_least(&old),
            "An image allocation floor decreased."
        );
        Ok(())
    }

    pub fn finish(
        self,
        db: &Connection,
        backup_id: &[u8; 32],
        now: i64,
        floors: &Floors,
        files: [Fingerprint; 2],
        revision: Revision,
    ) -> Result<()> {
        let [n, c] = files;
        let [names_expiry, content_expiry] = revision.private_expiry;
        let changed = db.execute(
            "UPDATE ImageMark SET names_len=?1,names_digest=?2,content_len=?3,content_digest=?4,
               checked_at=?5,floors=?6,rebuilt_revision=?8,rebuild_id=?9,checked_hash=?10,
               names_private_expired_at=?11,content_private_expired_at=?12
             WHERE one=1 AND revision=?7 AND checked_at IS NULL",
            params![
                n.length,
                n.digest,
                c.length,
                c.digest,
                now,
                floors.0,
                self.revision,
                revision.rebuild.revision,
                revision.rebuild.id,
                revision.check(backup_id, now, files),
                names_expiry,
                content_expiry,
            ],
        )?;
        ensure!(changed == 1, "Image mark changed during the build.");
        Ok(())
    }
}

fn read_checked(
    row: &rusqlite::Row<'_>,
    revision: i64,
    backup_id: &[u8; 32],
) -> Option<([Fingerprint; 2], Revision)> {
    if row.get::<_, [u8; 32]>(1).ok()? != *backup_id {
        return None;
    }
    let now = row.get::<_, i64>(2).ok()?;
    let files = [
        Fingerprint {
            length: row.get(3).ok()?,
            digest: row.get(4).ok()?,
        },
        Fingerprint {
            length: row.get(5).ok()?,
            digest: row.get(6).ok()?,
        },
    ];
    let checked = Revision {
        number: revision,
        rebuild: Rebuild {
            revision: row.get(7).ok()?,
            id: row.get(8).ok()?,
        },
        private_expiry: [row.get(10).ok()?, row.get(11).ok()?],
    };
    let hash = row.get::<_, [u8; 32]>(9).ok()?;
    ((1..=revision).contains(&checked.rebuild.revision)
        && checked.check(backup_id, now, files) == hash)
        .then_some((files, checked))
}
