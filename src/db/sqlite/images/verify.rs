use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension as _};

use super::{
    BuildFailure, Files, check_failure, expiry,
    mark::Fingerprint,
    projection::{self, KINDS, Table, tables},
    sqlite_failure,
};
use crate::{
    format1::image::{ImageFile, ImageKind, ImagePair, Refusal, check_writer_images},
    utils::format::escaped_path,
};

#[derive(Default)]
pub(super) struct Expiry {
    pub rows: i64,
    pub expired: i64,
    pub oldest: Option<i64>,
    pub stored: Option<i64>,
}

fn open_pair(
    files: &Files,
    pinned: &[u8; 32],
    fingerprints: [Fingerprint; 2],
) -> crate::format1::image::Result<ImagePair> {
    let [n, c] = fingerprints;
    let names = files.path(ImageKind::Names);
    let content = files.path(ImageKind::Content);
    check_writer_images(
        ImageFile {
            path: &names,
            digest: n.digest,
        },
        ImageFile {
            path: &content,
            digest: c.digest,
        },
        &files.0,
        *pinned,
    )
}

pub(super) fn previous_floors(
    working: &Connection,
    files: &Files,
    pinned: &[u8; 32],
) -> Result<()> {
    // Whatever says nothing about the pair stops here: the pair is the only
    // evidence beside the catalog that the catalog went back.
    let local = || {
        anyhow::anyhow!(
            "The local catalog images in {} cannot be compared with the working catalog. \
             Check that their disk works and has room for a copy of them, and run the \
             command again. If they cannot be read any more and this catalog was not put \
             back from an older copy, remove names.db and content.db there.",
            escaped_path(&files.0)
        )
    };
    let fingerprints = match files.fingerprints() {
        Ok(fingerprints) => fingerprints,
        // Not there, or not the plain files that a build leaves.
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) || matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EMLINK)) =>
        {
            return Ok(());
        }
        Err(_) => return Err(local()),
    };
    let pair = match open_pair(files, pinned, fingerprints) {
        Ok(pair) => pair,
        Err(Refusal::Local { .. }) => return Err(local()),
        Err(refusal @ Refusal::IntegrityTimeout) => {
            return Err(anyhow::anyhow!("{refusal} {}", local()));
        }
        Err(Refusal::Invalid { .. }) => return Ok(()),
    };
    for kind in KINDS {
        pair.check_writer_highwater(working, &format!("temp.{}", projection::meta(kind)), kind)
            .map_err(|refusal| match refusal {
                Refusal::Invalid { .. } => anyhow::anyhow!(
                    "The local catalog images are newer than the working catalog. If this \
                     catalog was recovered on purpose, remove names.db and content.db in {} \
                     and run the command again.",
                    escaped_path(&files.0)
                ),
                Refusal::Local { .. } => local(),
                Refusal::IntegrityTimeout => anyhow::anyhow!("{refusal} {}", local()),
            })?;
    }
    Ok(())
}

pub(super) fn missing_location(read: &Connection) -> rusqlite::Result<bool> {
    read.query_one(
        "SELECT EXISTS (SELECT 1 FROM LiveChunks l
            WHERE NOT EXISTS (SELECT 1 FROM LivePackEntries p WHERE p.chunk_id=l.chunk_id)
              AND NOT EXISTS (SELECT 1 FROM c.LostChunks a WHERE a.chunk_id=l.chunk_id))",
        [],
        |r| r.get(0),
    )
}

pub(super) fn pair(
    working: &Connection,
    files: &Files,
    pinned: &[u8; 32],
    fingerprints: [Fingerprint; 2],
    now: i64,
) -> Result<([Expiry; 2], ImagePair)> {
    let pair = open_pair(files, pinned, fingerprints)?;
    let read = pair.checked_rows();
    projection::reader_sets(read)
        .map_err(|error| check_failure(&error, "collect image reachability"))?;
    let missing = missing_location(read)
        .map_err(|error| sqlite_failure(&error, "check chunk locations", ""))?;
    ensure!(
        !missing,
        BuildFailure {
            stage: "check",
            table: "Chunks",
            detail: "no location or accepted loss"
        }
    );

    let duplicate: bool = read
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM n.Paths GROUP BY path HAVING count(*)>1)",
            [],
            |r| r.get(0),
        )
        .map_err(|error| sqlite_failure(&error, "check path identities", ""))?;
    ensure!(
        !duplicate,
        BuildFailure {
            stage: "check",
            table: "Paths",
            detail: "a path returned under another ID"
        }
    );

    expiry::prepare(working).map_err(|error| check_failure(&error, "prepare expiry evidence"))?;
    let mut expiry = [Expiry::default(), Expiry::default()];
    for ((kind, alias), stats) in KINDS.into_iter().zip(["n", "c"]).zip(&mut expiry) {
        for table in tables(kind) {
            let kept = compare(working, read, kind, alias, table)?;
            if table.is_large() {
                let total = count(read, &format!("{alias}.{}", table.name))?;
                let live = match table.name {
                    "PackEntries" => count(read, "LivePackEntries")?,
                    "Encodings" => count(read, "LiveEncodings")?,
                    _ => kept,
                };
                stats.rows += total - kept + live;
                stats.expired += total - kept;
                if total > kept
                    && let Some(t) = expiry::oldest(working, read, table, alias, now)
                        .map_err(|error| check_failure(&error, "compare expiry evidence"))?
                {
                    stats.oldest = Some(stats.oldest.map_or(t, |old| old.min(t)));
                }
            }
        }
        stats.stored = read
            .query_row(
                &format!("SELECT value FROM {alias}.Meta WHERE name='oldest_expired_at'"),
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|error| sqlite_failure(&error, "read image expiry", ""))?;
    }
    Ok((expiry, pair))
}

fn count(db: &Connection, table: &str) -> Result<i64> {
    db.query_one(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .map_err(|error| sqlite_failure(&error, "count image rows", ""))
}

fn compare(
    working: &Connection,
    read: &Connection,
    kind: ImageKind,
    alias: &str,
    table: &Table,
) -> Result<i64> {
    matching_rows(
        working,
        read,
        &table.working(kind),
        &table.archive(alias, true),
        table.columns().count(),
    )
    .map_err(|error| sqlite_failure(&error, "read", table.name))?
    .ok_or_else(|| {
        BuildFailure {
            stage: "compare",
            table: table.name,
            detail: "rows differ",
        }
        .into()
    })
}

// Both cursors advance through their own strictly ordered result sets.
// Matching values include storage class, and either side can end first.
pub(super) fn matching_rows(
    left: &Connection,
    right: &Connection,
    a: &str,
    b: &str,
    columns: usize,
) -> rusqlite::Result<Option<i64>> {
    let mut left = left.prepare(a)?;
    let mut right = right.prepare(b)?;
    let mut a = left.query([])?;
    let mut b = right.query([])?;
    let mut count = 0;
    loop {
        match (a.next()?, b.next()?) {
            (Some(a), Some(b)) => {
                for column in 0..columns {
                    if a.get_ref(column)? != b.get_ref(column)? {
                        return Ok(None);
                    }
                }
                count += 1;
            }
            (None, None) => return Ok(Some(count)),
            _ => return Ok(None),
        }
    }
}
