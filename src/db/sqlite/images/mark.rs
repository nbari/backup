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
        backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
        floors BLOB NOT NULL,
        names_len INTEGER CHECK (names_len > 0),
        names_digest BLOB CHECK (length(names_digest) = 32),
        content_len INTEGER CHECK (content_len > 0),
        content_digest BLOB CHECK (length(content_digest) = 32),
        checked_at INTEGER,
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
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(&mut file)?;
    Ok(Fingerprint {
        length: i64::try_from(meta.len()).map_err(io::Error::other)?,
        digest: *hasher.finalize().as_bytes(),
    })
}

pub(super) struct Mark {
    pub revision: i64,
    pub files: Option<[Fingerprint; 2]>,
}

impl Mark {
    pub fn begin(
        db: &mut Connection,
        backup_id: &[u8; 32],
        before_commit: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let old = tx.query_row(
            "SELECT revision,backup_id,checked_at,names_len,names_digest,content_len,content_digest
             FROM ImageMark WHERE one=1", [], |row| {
                let id: [u8; 32] = row.get(1)?;
                let time: Option<i64> = row.get(2)?;
                let files = if time.is_some() {
                    Some([
                        Fingerprint { length: row.get(3)?, digest: row.get(4)? },
                        Fingerprint { length: row.get(5)?, digest: row.get(6)? },
                    ])
                } else {
                    None
                };
                Ok((row.get::<_, i64>(0)?, id, files))
            },
        ).optional()?;
        let (revision, files) = if let Some((rev, id, files)) = old {
            (
                rev.checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("Image revision exhausted."))?,
                files.filter(|_| id == *backup_id),
            )
        } else {
            (1, None)
        };
        tx.execute(
            "INSERT INTO ImageMark(one,revision,backup_id,floors) VALUES(1,?1,?2,x'')
             ON CONFLICT(one) DO UPDATE SET revision=excluded.revision,backup_id=excluded.backup_id,checked_at=NULL,
              names_len=NULL,names_digest=NULL,content_len=NULL,content_digest=NULL",
            params![revision, backup_id],
        )?;
        before_commit(&tx)?;
        tx.commit()?;
        Ok(Self { revision, files })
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
        &self,
        db: &Connection,
        now: i64,
        floors: &Floors,
        files: &[Fingerprint; 2],
    ) -> Result<()> {
        let [n, c] = files;
        let changed = db.execute(
            "UPDATE ImageMark SET names_len=?1,names_digest=?2,content_len=?3,content_digest=?4,
               checked_at=?5,floors=?6 WHERE one=1 AND revision=?7 AND checked_at IS NULL",
            params![
                n.length,
                n.digest,
                c.length,
                c.digest,
                now,
                floors.0,
                self.revision
            ],
        )?;
        ensure!(changed == 1, "Image mark changed during the build.");
        Ok(())
    }
}
