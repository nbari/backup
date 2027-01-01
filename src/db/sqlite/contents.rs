//! Content manifests and the chunks they reference.

use super::SqliteCatalog;
use crate::utils::{
    chunk::{ChunkHash, MAX_CHUNK_LEN},
    hash::ContentId,
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::HashSet;

#[cfg(test)]
mod tests;

pub(crate) const MANIFEST_PAGE_ROWS: u16 = 128;

pub(super) const LOST_REFERENCES: &str = "WITH affected(content_id) AS MATERIALIZED (
    SELECT f.content_id FROM LostChunks CROSS JOIN Contents AS f USING (chunk_id)
    WHERE f.form = 1 AND f.chunk_id IS NOT NULL
    UNION
    SELECT m.content_id FROM LostChunks CROSS JOIN ContentChunks AS m USING (chunk_id)
)
SELECT content_id, NULL FROM affected
UNION ALL
SELECT NULL, a.set_id FROM affected CROSS JOIN AttributeContents AS a USING (content_id)
GROUP BY a.set_id";

#[derive(Default)]
pub(crate) struct LostReferences {
    contents: HashSet<i64>,
    attribute_sets: HashSet<i64>,
}

#[derive(Clone, Copy)]
pub(crate) enum ContentLoss {
    Unaccepted,
    Mixed,
    Accepted,
}

impl LostReferences {
    pub(super) fn read(conn: &Connection) -> Result<Self> {
        let mut stmt = conn.prepare_cached(LOST_REFERENCES)?;
        let mut rows = stmt.query([])?;
        let mut affected = Self::default();
        while let Some(row) = rows.next()? {
            if let Some(content) = row.get(0)? {
                affected.contents.insert(content);
            } else {
                affected.attribute_sets.insert(row.get(1)?);
            }
        }
        Ok(affected)
    }

    pub(super) fn contains(&self, content: i64, attribute_set: Option<i64>) -> bool {
        self.contents.contains(&content)
            || attribute_set.is_some_and(|set| self.attribute_sets.contains(&set))
    }
}

// Deduplicate both fan-outs before following a set or a manifest shared by
// many names. Entry-scoped lookups use EntryContents.
macro_rules! reached_contents {
    ($entries:literal) => {
        concat!(
            "WITH selected AS MATERIALIZED (", $entries, "),
            sets AS (SELECT DISTINCT attrs_id AS set_id FROM selected WHERE attrs_id IS NOT NULL)
            SELECT content_id FROM selected WHERE content_id IS NOT NULL
            UNION
            SELECT ac.content_id FROM sets CROSS JOIN AttributeContents AS ac USING (set_id)"
        )
    };
}

macro_rules! reached_chunks {
    () => {
        "SELECT f.chunk_id FROM needed_contents
    CROSS JOIN Contents AS f USING (content_id) WHERE f.form = 1
    UNION
    SELECT cc.chunk_id FROM needed_contents CROSS JOIN ContentChunks AS cc USING (content_id)"
    };
}

macro_rules! active_contents {
    () => {
        super::contents::reached_contents!(
            "SELECT content_id, attrs_id FROM Entries INDEXED BY idx_entries_one_active
             WHERE is_active = 1"
        )
    };
}

// Find the first completed version in the interval by an indexed seek. If
// it is outside the interval, every later completed version is outside too.
macro_rules! completed_in_interval {
    ($db:literal, $entry:literal, $last:literal) => {
        concat!(
            "(SELECT v.version_id FROM ",
            $db,
            "Versions AS v
                WHERE v.version_id >= ",
            $entry,
            ".first_version
                  AND v.completed_at IS NOT NULL
                ORDER BY v.version_id LIMIT 1) <= ",
            $last
        )
    };
}

pub(super) use {active_contents, reached_chunks, reached_contents};

pub(super) const SCHEMA: &str = concat!(
    "
CREATE TABLE ContentChunks (
    content_id INTEGER NOT NULL REFERENCES Contents(content_id),
    seq       INTEGER NOT NULL CHECK (seq >= 0),
    chunk_id  INTEGER NOT NULL REFERENCES Chunks(chunk_id),
    offset    INTEGER NOT NULL CHECK (offset >= 0),
    PRIMARY KEY (content_id, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_contentchunks_chunk ON ContentChunks(chunk_id);
CREATE INDEX idx_contentchunks_distinct ON ContentChunks(content_id, chunk_id);

-- The logical manifest includes a synthetic first slot for form 1.
CREATE VIEW ContentMap(content_id, seq, chunk_id, offset) AS
    SELECT content_id, seq, chunk_id, offset FROM ContentChunks
    UNION ALL
    SELECT content_id, 0, chunk_id, 0 FROM Contents WHERE form = 1;

-- Project a tagged identity when looking up content by its row number.
CREATE VIEW ContentIdentities(content_id, identity) AS
    SELECT f.content_id, CASE f.form
        WHEN 0 THEN x'00'
        WHEN 1 THEN CAST(x'01' || c.hash AS BLOB)
        WHEN 2 THEN CAST(x'02' || f.hash AS BLOB)
    END
    FROM Contents AS f LEFT JOIN Chunks AS c USING (chunk_id);

CREATE VIEW EntryContents(entry_id, content_id) AS
    SELECT entry_id, content_id FROM Entries WHERE content_id IS NOT NULL
    UNION ALL
    SELECT e.entry_id, ac.content_id FROM AttributeContents AS ac
    JOIN Entries AS e ON e.attrs_id = ac.set_id;

CREATE VIEW LiveEntries(entry_id) AS
    SELECT e.entry_id FROM Entries AS e LEFT JOIN Ends AS x USING (entry_id)
    WHERE ",
    completed_in_interval!("", "e", "coalesce(x.last_version, 9223372036854775807)"),
    ";

CREATE VIEW LiveContents(content_id) AS
    ",
    reached_contents!(
        "SELECT e.content_id, e.attrs_id FROM LiveEntries
    CROSS JOIN Entries AS e USING (entry_id)"
    ),
    ";

CREATE VIEW LiveChunks(chunk_id) AS
    WITH needed_contents AS MATERIALIZED (SELECT content_id FROM LiveContents)
    ",
    reached_chunks!(),
    ";

CREATE TABLE LostChunks (
    chunk_id INTEGER PRIMARY KEY REFERENCES Chunks(chunk_id) ON DELETE CASCADE,
    accepted_at INTEGER NOT NULL,
    shown_version INTEGER NOT NULL
) STRICT;
"
);

pub(super) fn clear_confirmed_loss(conn: &Connection, pack_id: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "DELETE FROM LostChunks WHERE chunk_id IN (
            SELECT e.chunk_id FROM PackEntries pe CROSS JOIN Encodings e USING (enc_id)
            WHERE pe.pack_id = ?1
         )",
        )?
        .execute([pack_id])?
        != 0)
}

impl SqliteCatalog {
    /// While the writer lock is held, a scan may reuse this snapshot. Confirmed
    /// copies can clear losses during the scan, making it only more conservative.
    pub(crate) fn lost_references(&self) -> Result<LostReferences> {
        LostReferences::read(&*self.pool.get()?)
    }

    /// Check present encodings before a scan can reuse an expired identity.
    pub(crate) fn prepare_chunk_reuse(&self) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        discard_unusable_expired_chunks(&tx)?;
        tx.commit()?;
        Ok(())
    }
}

/// Keep the physical encodings. Drop the expired logical identities and
/// their dependents so rediscovered bytes get a fresh chunk number.
pub(super) fn discard_unusable_expired_chunks(tx: &Transaction<'_>) -> Result<()> {
    use crate::format1::chunk::valid_encoding_length;

    {
        let mut encodings = tx.prepare(
            "SELECT e.chunk_id, e.codec, c.size, e.enc_len, k.key_id IS NOT NULL
             FROM Encodings AS e CROSS JOIN Chunks AS c USING (chunk_id)
             LEFT JOIN Keys AS k USING (key_id)
             WHERE EXISTS (SELECT 1 FROM PackEntries WHERE enc_id = e.enc_id)",
        )?;
        let mut rows = encodings.query([])?;
        let mut discard = None;
        while let Some(row) = rows.next()? {
            if !row.get::<_, bool>(4)?
                || !valid_encoding_length(
                    row.get(1)?,
                    usize::try_from(row.get::<_, i64>(2)?)?,
                    usize::try_from(row.get::<_, i64>(3)?)?,
                )
            {
                if discard.is_none() {
                    tx.execute(
                        "CREATE TEMP TABLE ExpiredChunkIds (chunk_id INTEGER PRIMARY KEY)",
                        [],
                    )?;
                    discard =
                        Some(tx.prepare("INSERT OR IGNORE INTO ExpiredChunkIds VALUES (?1)")?);
                }
                if let Some(discard) = &mut discard {
                    discard.execute([row.get::<_, i64>(0)?])?;
                }
            }
        }
        if discard.is_none() {
            return Ok(());
        }
    }
    tx.execute_batch(
        "CREATE TEMP TABLE ExpiredContentIds (content_id INTEGER PRIMARY KEY);
         DELETE FROM ExpiredChunkIds WHERE chunk_id IN (SELECT chunk_id FROM LiveChunks);
         INSERT OR IGNORE INTO ExpiredContentIds
             SELECT f.content_id FROM ExpiredChunkIds CROSS JOIN Contents AS f USING (chunk_id)
             UNION ALL
             SELECT m.content_id FROM ExpiredChunkIds CROSS JOIN ContentChunks AS m USING (chunk_id);",
    )?;
    discard_expired_contents(tx)?;
    tx.execute_batch(
        "DELETE FROM Chunks WHERE chunk_id IN (SELECT chunk_id FROM ExpiredChunkIds);
         DROP TABLE ExpiredChunkIds;",
    )?;
    Ok(())
}

/// Drop the logical dependents of the selected expired contents. Pack maps
/// name encodings and survive this cleanup.
fn discard_expired_contents(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE ExpiredSetIds (set_id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE ExpiredEntryIds (entry_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO ExpiredSetIds
             SELECT a.set_id FROM ExpiredContentIds
             CROSS JOIN AttributeContents AS a USING (content_id);
         INSERT OR IGNORE INTO ExpiredEntryIds
             SELECT e.entry_id FROM ExpiredContentIds CROSS JOIN Entries AS e USING (content_id)
             UNION ALL
             SELECT e.entry_id FROM ExpiredSetIds CROSS JOIN Entries AS e ON e.attrs_id = set_id;
         DELETE FROM StatCache WHERE entry_id IN (SELECT entry_id FROM ExpiredEntryIds);
         DELETE FROM Entries WHERE entry_id IN (SELECT entry_id FROM ExpiredEntryIds);
         DELETE FROM AttributeSets WHERE set_id IN (SELECT set_id FROM ExpiredSetIds);
         DELETE FROM ContentChunks WHERE content_id IN (SELECT content_id FROM ExpiredContentIds);
         DELETE FROM Contents WHERE content_id IN (SELECT content_id FROM ExpiredContentIds);
         DROP TABLE ExpiredEntryIds;
         DROP TABLE ExpiredSetIds;
         DROP TABLE ExpiredContentIds;",
    )?;
    Ok(())
}

fn reusable_content(tx: &Transaction<'_>, id: i64) -> Result<bool> {
    let live = tx
        .prepare_cached(
            "SELECT EXISTS (
                SELECT 1 FROM EntryContents AS origin CROSS JOIN LiveEntries USING (entry_id)
                WHERE origin.content_id = ?1
             )",
        )?
        .query_one([id], |row| row.get::<_, bool>(0))?;
    if live {
        return Ok(true);
    }
    match super::check::content_extents(tx, Some(id)) {
        Ok(()) => Ok(true),
        Err(error) if error.is::<super::check::InvalidExtents>() => {
            tx.execute(
                "CREATE TEMP TABLE ExpiredContentIds (content_id INTEGER PRIMARY KEY)",
                [],
            )?;
            tx.execute("INSERT INTO ExpiredContentIds VALUES (?1)", [id])?;
            discard_expired_contents(tx)?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
pub(super) fn accept_loss(conn: &Connection, chunk: i64, accepted_at: i64) -> Result<()> {
    let changed = conn
        .prepare_cached(
            "INSERT INTO LostChunks(chunk_id, accepted_at, shown_version)
         SELECT chunk_id, ?2, (SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL) FROM LiveChunks WHERE chunk_id = ?1",
        )?
        .execute(params![chunk, accepted_at])?;
    ensure!(
        changed == 1,
        "Only a chunk used by a completed version can be given up"
    );
    Ok(())
}

impl SqliteCatalog {
    #[cfg(test)]
    pub(crate) fn check_publication_locations(&self) -> Result<()> {
        let conn = self.pool.get()?;
        if let Some(chunk) = unlocated_chunk(&conn, None)? {
            anyhow::bail!(
                "Cannot publish the catalog because live chunk {chunk} has no pack location"
            );
        }
        Ok(())
    }
}

/// The new version must have locations for its chunks before it can commit.
/// A pack map from an unconfirmed write does not supply previously unkept data.
pub(super) fn check_scan_locations(conn: &Connection, version: i64) -> Result<()> {
    if let Some(chunk) = unlocated_chunk(conn, Some(version))? {
        return Err(UnlocatedScanChunk(chunk).into());
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct UnlocatedScanChunk(i64);

impl std::fmt::Display for UnlocatedScanChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Cannot record the version because chunk {} has no stored pack location",
            self.0
        )
    }
}

impl std::error::Error for UnlocatedScanChunk {}

/// Indexed lookups against the separate identity domains of profile 1.
macro_rules! content_number {
    ($identity:literal) => {
        concat!(
            "CASE substr(",
            $identity,
            ", 1, 1)
                WHEN x'00' THEN (SELECT content_id FROM Contents WHERE form = 0 AND profile = 1)
                WHEN x'01' THEN (
                    SELECT one_content.content_id FROM Chunks AS c
                    CROSS JOIN Contents AS one_content USING (chunk_id)
                    WHERE c.hash = substr(",
            $identity,
            ", 2)
                    AND one_content.form = 1 AND one_content.profile = 1
                )
                WHEN x'02' THEN (
                    SELECT content_id FROM Contents WHERE hash = substr(",
            $identity,
            ", 2)
                    AND form = 2 AND profile = 1
                )
             END"
        )
    };
}
pub(crate) use content_number;

// Keep each reverse seek on its own index. Joining the compound views to
// one another can build an automatic index of all manifests for a lookup.
macro_rules! content_reached {
    ($db:literal, $content:literal, $scope:expr) => {
        concat!(
            "EXISTS (
                SELECT 1 FROM ",
            $db,
            "Entries AS origin
                WHERE origin.content_id = ",
            $content,
            $scope,
            "
                UNION ALL
                SELECT 1 FROM ",
            $db,
            "AttributeContents AS ac
                CROSS JOIN ",
            $db,
            "Entries AS origin ON origin.attrs_id = ac.set_id
                WHERE ac.content_id = ",
            $content,
            $scope,
            "
             )"
        )
    };
}
pub(super) use content_reached;

macro_rules! chunk_reached {
    ($db:literal, $chunk:literal, $scope:expr) => {
        concat!(
            "EXISTS (
                SELECT 1 FROM ",
            $db,
            "ContentChunks AS member
                WHERE member.chunk_id = ",
            $chunk,
            " AND ",
            super::contents::content_reached!($db, "member.content_id", $scope),
            " UNION ALL
                SELECT 1 FROM ",
            $db,
            "Contents AS member
                WHERE member.form = 1 AND member.chunk_id = ",
            $chunk,
            " AND ",
            super::contents::content_reached!($db, "member.content_id", $scope),
            ")"
        )
    };
}
pub(super) use chunk_reached;

macro_rules! live_entry {
    ($db:literal) => {
        concat!(
            " AND EXISTS (SELECT 1 FROM ",
            $db,
            "LiveEntries WHERE entry_id = origin.entry_id)"
        )
    };
}
pub(super) use live_entry;

const LOCATION_QUERY: &str = concat!(
    "WITH needed_contents AS MATERIALIZED (",
    active_contents!(),
    "), scan_chunks AS (",
    reached_chunks!(),
    "),
    needed_chunks AS (
        SELECT chunk_id FROM LiveChunks WHERE ?1 IS NULL
        UNION ALL
        SELECT chunk_id FROM scan_chunks WHERE ?1 IS NOT NULL
    )
    SELECT live.chunk_id FROM needed_chunks AS live
    WHERE NOT EXISTS (SELECT 1 FROM LostChunks WHERE chunk_id = live.chunk_id)
      AND NOT EXISTS (
          SELECT 1 FROM Encodings AS e CROSS JOIN PackEntries AS pe USING (enc_id)
          CROSS JOIN Packs AS p USING (pack_id) WHERE e.chunk_id = live.chunk_id
            AND (?1 IS NULL OR EXISTS (
                SELECT 1 FROM PackCopies WHERE pack_id = pe.pack_id
                  AND state IN ('uploaded', 'verified')
            ) OR ",
    chunk_reached!(
        "",
        "live.chunk_id",
        concat!(
            " AND ",
            completed_in_interval!(
                "",
                "origin",
                "min(?1 - 1, coalesce((SELECT last_version FROM Ends
                WHERE entry_id = origin.entry_id), 9223372036854775807))"
            )
        )
    ),
    ")) LIMIT 1"
);

fn unlocated_chunk(conn: &Connection, scan: Option<i64>) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(LOCATION_QUERY)?
        .query_row([scan], |row| row.get(0))
        .optional()?)
}

pub(super) fn find(conn: &Connection, id: &ContentId) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(concat!("SELECT ", content_number!("?1")))?
        .query_one([id], |row| row.get(0))?)
}

/// Whether a call recorded the supplied manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recorded {
    New,
    /// The content keeps its recorded manifest. Those cuts determine which
    /// chunks are needed for this content.
    AlreadyOnRecord,
}

/// A chunk's place in a content, with its size in bytes before encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestChunk {
    pub seq: u64,
    pub offset: u64,
    pub hash: ChunkHash,
    pub size: u64,
}

/// The manifest header, including the expected extent of an empty content.
pub(crate) struct ContentManifest {
    content_id: i64,
    form: u8,
    pub size: u64,
    pub chunks: u64,
}

impl SqliteCatalog {
    pub(crate) fn content_number(&self, id: &ContentId) -> Result<i64> {
        find(&*self.pool.get()?, id)?.context("No content with the recorded identity")
    }

    pub(crate) fn content_loss(&self, id: &ContentId) -> Result<ContentLoss> {
        let conn = self.pool.get()?;
        let classification = conn
            .prepare_cached(concat!(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM LostChunks) THEN coalesce((
                    SELECT CASE WHEN accepted = 0 THEN 0 WHEN accepted = chunks THEN 2 ELSE 1 END
                    FROM (
                        SELECT f.chunks, (
                            SELECT count(*) FROM ContentChunks AS m
                            CROSS JOIN LostChunks USING (chunk_id)
                            WHERE m.content_id = f.content_id
                        ) + (
                            f.form = 1 AND EXISTS (
                                SELECT 1 FROM LostChunks WHERE chunk_id = f.chunk_id
                            )
                        ) AS accepted
                        FROM Contents AS f WHERE f.content_id = ",
                content_number!("?1"),
                " LIMIT 1)), 0) ELSE 0 END"
            ))?
            .query_one([id], |row| row.get::<_, u8>(0))?;
        Ok(match classification {
            2 => ContentLoss::Accepted,
            1 => ContentLoss::Mixed,
            _ => ContentLoss::Unaccepted,
        })
    }

    pub(crate) fn chunk_has_accepted_loss(&self, hash: ChunkHash) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM Chunks CROSS JOIN LostChunks USING (chunk_id)
                            WHERE hash = ?1)",
            )?
            .query_one([hash.as_bytes()], |row| row.get(0))?)
    }

    pub(crate) fn content_manifest(&self, hash: &ContentId) -> Result<ContentManifest> {
        let conn = self.pool.get()?;
        let (content_id, form, size, chunks): (i64, u8, i64, i64) = conn
            .prepare_cached(concat!(
                "SELECT content_id, form, size, chunks FROM Contents WHERE content_id = ",
                content_number!("?1")
            ))?
            .query_row([hash], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .context("Cannot read the content manifest")?;
        Ok(ContentManifest {
            content_id,
            form,
            size: u64::try_from(size)?,
            chunks: u64::try_from(chunks)?,
        })
    }

    pub(crate) fn manifest_page(
        &self,
        manifest: &ContentManifest,
        from: u64,
    ) -> Result<Vec<ManifestChunk>> {
        let conn = self.pool.get()?;
        // Keep a row whose chunk is missing so reading the page reports the damage.
        let sql = if manifest.form == 1 {
            // Include malformed physical rows so callers can detect an
            // unexpected tail even on a single-chunk content.
            "SELECT cc.seq, cc.offset, c.hash, c.size
             FROM ContentMap AS cc LEFT JOIN Chunks AS c USING (chunk_id)
             WHERE cc.content_id = ?1 AND cc.seq >= ?2
             ORDER BY cc.seq LIMIT ?3"
        } else {
            "SELECT cc.seq, cc.offset, c.hash, c.size
             FROM ContentChunks AS cc LEFT JOIN Chunks AS c USING (chunk_id)
             WHERE cc.content_id = ?1 AND cc.seq >= ?2
             ORDER BY cc.seq LIMIT ?3"
        };
        let mut stmt = conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params![
            manifest.content_id,
            i64::try_from(from)?,
            MANIFEST_PAGE_ROWS,
        ])?;
        let mut chunks = Vec::new();
        while let Some(row) = rows.next()? {
            chunks.push(ManifestChunk {
                seq: u64::try_from(row.get::<_, i64>(0)?)?,
                offset: u64::try_from(row.get::<_, i64>(1)?)?,
                hash: ChunkHash::from_bytes(row.get(2)?),
                size: u64::from(row.get::<_, u32>(3)?),
            });
        }
        Ok(chunks)
    }

    /// Record a pack content from a stream of manifest entries in order.
    /// Spool the manifest before calling: the stream is read while a write
    /// transaction is open. A content already on record keeps its first
    /// manifest and the supplied stream is left unread.
    ///
    /// # Errors
    /// Returns an error for an invalid or unreadable manifest,
    /// a size that conflicts with a record, or a catalog write failure.
    /// No changes are committed on error.
    pub fn record_content(
        &self,
        hash: &ContentId,
        size: u64,
        manifest: impl IntoIterator<Item = Result<ManifestChunk>>,
    ) -> Result<Recorded> {
        let stored_size = i64::try_from(size)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(id) = find(&tx, hash)?
            && reusable_content(&tx, id)?
        {
            let recorded_size: i64 = tx
                .prepare_cached("SELECT size FROM Contents WHERE content_id = ?1")?
                .query_one([id], |row| row.get(0))?;
            ensure!(
                recorded_size == stored_size,
                "The manifest on record for content {hash} differs from its bytes"
            );
            return Ok(Recorded::AlreadyOnRecord);
        }

        super::check::pack_and_content_counters(&tx)?;
        let mut entries = manifest.into_iter();
        match hash {
            ContentId::Empty => {
                ensure!(
                    size == 0 && entries.next().is_none(),
                    "Invalid empty content"
                );
                tx.prepare_cached(
                    "INSERT INTO Contents (form, size, chunks, profile) VALUES (0, 0, 0, 1)",
                )?
                .execute([])?;
            }
            ContentId::One(chunk) => {
                let entry = entries.next().context("Missing single content chunk")??;
                ensure!(
                    entry.seq == 0
                        && entry.offset == 0
                        && entry.hash == *chunk
                        && entry.size == size
                        && entries.next().is_none(),
                    "Invalid single-chunk content"
                );
                let chunk_id = record_chunk(&tx, *chunk, size)?;
                tx.prepare_cached(
                    "INSERT INTO Contents (form, chunk_id, size, chunks, profile) VALUES (1, ?1, ?2, 1, 1)",
                )?.execute(params![chunk_id, stored_size])?;
            }
            ContentId::Many(hash) => {
                // The transaction keeps the unfinished manifest and its
                // parent private until the final chunk count is known.
                let content_id: i64 = tx
                    .prepare_cached(
                        "INSERT INTO Contents (form, hash, size, chunks, profile)
                     VALUES (2, ?1, ?2, 2, 1) RETURNING content_id",
                    )?
                    .query_one(params![hash.as_bytes().as_slice(), stored_size], |row| {
                        row.get(0)
                    })?;
                let chunks = stream_manifest(&tx, content_id, size, entries)?;
                ensure!(chunks >= 2, "Multi-chunk content has fewer than two chunks");
                tx.prepare_cached("UPDATE Contents SET chunks = ?1 WHERE content_id = ?2")?
                    .execute(params![i64::try_from(chunks)?, content_id])?;
            }
        }
        tx.commit()?;
        Ok(Recorded::New)
    }
}

fn stream_manifest(
    conn: &Connection,
    content_id: i64,
    size: u64,
    manifest: impl IntoIterator<Item = Result<ManifestChunk>>,
) -> Result<u64> {
    let mut insert = conn.prepare_cached(
        "INSERT INTO ContentChunks (content_id, seq, chunk_id, offset) VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut seq = 0;
    let mut offset = 0_u64;
    for entry in manifest {
        let entry = entry?;
        ensure!(
            entry.seq == seq,
            "Expected manifest sequence {seq}, got {}",
            entry.seq
        );
        ensure!(
            entry.offset == offset,
            "Expected manifest offset {offset}, got {}",
            entry.offset
        );
        let chunk_size = usize::try_from(entry.size)?;
        ensure!(
            (1..=MAX_CHUNK_LEN).contains(&chunk_size),
            "Invalid size of manifest chunk {seq}"
        );
        let end = offset
            .checked_add(entry.size)
            .filter(|&end| end <= size)
            .ok_or_else(|| anyhow!("Manifest exceeds the content size at chunk {seq}"))?;
        let chunk_id = record_chunk(conn, entry.hash, entry.size)?;
        insert.execute(params![
            content_id,
            i64::try_from(seq)?,
            chunk_id,
            i64::try_from(offset)?
        ])?;
        offset = end;
        seq += 1;
    }
    ensure!(
        offset == size,
        "Manifest covers {offset} bytes, expected {size}"
    );
    Ok(seq)
}

/// Reuse a chunk only when its size agrees with the one on record.
pub(super) fn record_chunk(conn: &Connection, hash: ChunkHash, size: u64) -> Result<i64> {
    let values = params![hash.as_bytes().as_slice(), i64::try_from(size)?];
    let stored: Option<(i64, i64)> = conn
        .prepare_cached("SELECT chunk_id, size FROM Chunks WHERE hash = ?1")?
        .query_row([hash.as_bytes().as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    if let Some((id, stored_size)) = stored {
        ensure!(
            i64::try_from(size)? == stored_size,
            "Chunk size differs from the one on record"
        );
        return Ok(id);
    }
    Ok(conn
        .prepare_cached("INSERT INTO Chunks (hash, size) VALUES (?1, ?2) RETURNING chunk_id")?
        .query_one(values, |row| row.get(0))?)
}
