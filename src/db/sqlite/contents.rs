//! Content manifests and the chunks they reference.

use super::SqliteCatalog;
use crate::utils::{
    chunk::{ChunkHash, MAX_CHUNK_LEN},
    hash::ContentId,
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

#[cfg(test)]
mod tests;

pub(super) const SCHEMA: &str = "
CREATE TABLE ContentChunks (
    content_id INTEGER NOT NULL REFERENCES Files(file_id),
    seq       INTEGER NOT NULL CHECK (seq >= 0),
    chunk_id  INTEGER NOT NULL REFERENCES Chunks(chunk_id),
    offset    INTEGER NOT NULL CHECK (offset >= 0),
    PRIMARY KEY (content_id, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_contentchunks_chunk ON ContentChunks(chunk_id);
CREATE INDEX idx_contentchunks_distinct ON ContentChunks(content_id, chunk_id);
";

/// How a catalog stores its contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    Blobs,
    Packs,
}

impl Layout {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Blobs => "blobs",
            Self::Packs => "packs",
        }
    }
}

/// Whether a call recorded the supplied manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recorded {
    New,
    /// The content keeps its recorded manifest. Callers must not count the
    /// chunks they sealed for the supplied manifest as needed by this content.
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
    file_id: i64,
    pub size: u64,
    pub chunks: u64,
}

impl SqliteCatalog {
    pub(crate) fn content_manifest(&self, hash: &ContentId) -> Result<ContentManifest> {
        let conn = self.pool.get()?;
        let (file_id, size, chunks): (i64, i64, i64) = conn
            .prepare_cached(
                "SELECT file_id, size, chunks FROM Files WHERE hash = ?1 AND chunks IS NOT NULL",
            )?
            .query_row([hash], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .context("Cannot read the content manifest")?;
        Ok(ContentManifest {
            file_id,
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
        let mut stmt = conn.prepare_cached(
            "SELECT cc.seq, cc.offset, c.hash, c.size
             FROM ContentChunks AS cc CROSS JOIN Chunks AS c USING (chunk_id)
             WHERE cc.content_id = ?1 AND cc.seq >= ?2
             ORDER BY cc.seq LIMIT 128",
        )?;
        let mut rows = stmt.query(params![manifest.file_id, i64::try_from(from)?])?;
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

    /// Read the catalog's storage layout.
    ///
    /// # Errors
    /// Returns an error if the layout is missing, unknown or unreadable.
    pub fn layout(&self) -> Result<Layout> {
        layout_in(&*self.pool.get()?)
    }

    /// Record a pack content from a stream of manifest entries in order.
    /// Spool the manifest before calling: the stream is read while a write
    /// transaction is open. A content already on record keeps its first
    /// manifest and the supplied stream is left unread.
    ///
    /// # Errors
    /// Returns an error for a blob catalog, an invalid or unreadable manifest,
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
        ensure!(
            layout_in(&tx)? == Layout::Packs,
            "Content manifests require a pack catalog"
        );
        let recorded: Option<(Option<i64>, Option<i64>)> = tx
            .prepare_cached("SELECT size, chunks FROM Files WHERE hash = ?1")?
            .query_row([hash], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        if let Some((recorded_size, chunks)) = recorded {
            ensure!(
                recorded_size == Some(stored_size) && chunks.is_some(),
                "Content {hash} differs from the content on record"
            );
            return Ok(Recorded::AlreadyOnRecord);
        }

        // Give the manifest its parent now and set the final count once
        // the stream ends. The transaction keeps both private until then.
        let content_id: i64 = tx.query_row(
            "INSERT INTO Files (hash, size, chunks) VALUES (?1, ?2, ?3) RETURNING file_id",
            params![hash, stored_size, stored_size != 0],
            |row| row.get(0),
        )?;
        let chunks = stream_manifest(&tx, content_id, size, manifest)?;
        tx.prepare_cached("UPDATE Files SET chunks = ?1 WHERE file_id = ?2")?
            .execute(params![i64::try_from(chunks)?, content_id])?;
        tx.commit()?;
        Ok(Recorded::New)
    }
}

pub(super) fn layout_in(conn: &Connection) -> Result<Layout> {
    conn.prepare_cached("SELECT value FROM Config WHERE name = 'layout'")?
        .query_row([], |row| match row.get_ref(0)?.as_str()? {
            "blobs" => Ok(Some(Layout::Blobs)),
            "packs" => Ok(Some(Layout::Packs)),
            _ => Ok(None),
        })
        .context("Cannot read the catalog layout")?
        .ok_or_else(|| anyhow!("Unknown catalog layout"))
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
    let inserted = conn
        .prepare_cached(
            "INSERT INTO Chunks (hash, size) VALUES (?1, ?2)
             ON CONFLICT (hash) DO NOTHING RETURNING chunk_id",
        )?
        .query_row(values, |row| row.get(0))
        .optional()?;
    if let Some(id) = inserted {
        return Ok(id);
    }
    conn.prepare_cached("SELECT chunk_id FROM Chunks WHERE hash = ?1 AND size = ?2")?
        .query_row(values, |row| row.get(0))
        .optional()?
        .ok_or_else(|| anyhow!("Chunk size differs from the one on record"))
}
