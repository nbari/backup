//! A fixed set of missing chunks and the evidence for them in repair scratch.

use super::{PackSource, PackWork};
use crate::{
    db::sqlite::contents::{chunk_reached, live_entry},
    storage::PackHash,
    utils::{chunk::ChunkHash, hash::BlobDigest},
};
use anyhow::Result;
use rusqlite::{OptionalExtension, Row, params};

pub(crate) struct SearchEntry {
    pub chunk: i64,
    pub encoding: i64,
    pub offset: u64,
    pub hash: ChunkHash,
    pub size: u32,
    pub key: i64,
    pub seq: i64,
    pub codec: u8,
    pub digest: BlobDigest,
}

fn entry(row: &Row<'_>) -> rusqlite::Result<SearchEntry> {
    Ok(SearchEntry {
        chunk: row.get(0)?,
        encoding: row.get(1)?,
        offset: u64::from(row.get::<_, u32>(2)?),
        hash: ChunkHash::from_bytes(row.get(3)?),
        size: row.get(4)?,
        key: row.get(5)?,
        seq: row.get(6)?,
        codec: row.get(7)?,
        digest: BlobDigest {
            len: u64::from(row.get::<_, u32>(8)?),
            hash: row.get(9)?,
        },
    })
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static FULL_SEARCH: ();
}

impl PackWork {
    pub(crate) fn begin_search(&self) -> Result<()> {
        self.0.execute_batch(concat!(
            "CREATE TABLE wanted(chunk_id INTEGER PRIMARY KEY, unmapped INTEGER NOT NULL,
                 accepted INTEGER NOT NULL, uncertain INTEGER NOT NULL DEFAULT 0,
                 found INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE saved(chunk_id INTEGER PRIMARY KEY, winner INTEGER NOT NULL, bytes BLOB NOT NULL);
             CREATE TABLE batch(size INTEGER NOT NULL);
             INSERT INTO batch VALUES(0);
             CREATE TRIGGER staged AFTER INSERT ON saved BEGIN
                 UPDATE wanted SET found=1 WHERE chunk_id=NEW.chunk_id;
                 UPDATE batch SET size=size+length(NEW.bytes);
             END;
             CREATE TABLE places(pack_id INTEGER PRIMARY KEY, hash BLOB NOT NULL, len INTEGER NOT NULL);
             CREATE TABLE seen_versions(id TEXT PRIMARY KEY) WITHOUT ROWID;
             INSERT INTO wanted(chunk_id,unmapped,accepted)
             SELECT c.chunk_id, NOT EXISTS(
                 SELECT 1 FROM catalog.Encodings e CROSS JOIN catalog.PackEntries pe USING(enc_id)
                 CROSS JOIN catalog.Packs p USING(pack_id) WHERE e.chunk_id=c.chunk_id),
                 EXISTS(SELECT 1 FROM catalog.LostChunks l WHERE l.chunk_id=c.chunk_id)
             FROM catalog.Chunks c WHERE NOT EXISTS(
                 SELECT 1 FROM catalog.Encodings e CROSS JOIN catalog.PackEntries pe USING(enc_id)
                 CROSS JOIN catalog.PackCopies pc USING(pack_id)
                 WHERE e.chunk_id=c.chunk_id AND pc.state IN ('uploaded','verified'))
             AND ",
            chunk_reached!("catalog.", "c.chunk_id", live_entry!("catalog.")),
            "; INSERT OR IGNORE INTO places
             SELECT p.pack_id,p.hash,p.len FROM wanted CROSS JOIN catalog.Encodings e USING(chunk_id)
             CROSS JOIN catalog.PackEntries pe USING(enc_id) CROSS JOIN catalog.Packs p USING(pack_id);"
        ))?;
        Ok(())
    }

    pub(crate) fn search_packs(&self, after: i64) -> Result<Vec<PackSource>> {
        Ok(self
            .0
            .prepare_cached(
                "SELECT pack_id,hash,len FROM places WHERE pack_id>?1 ORDER BY pack_id LIMIT 128",
            )?
            .query_map([after], |row| {
                Ok(PackSource {
                    id: row.get(0)?,
                    hash: PackHash::from_bytes(row.get(1)?),
                    len: u64::from(row.get::<_, u32>(2)?),
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    // A pack has a fixed upper bound on the number of encodings.
    pub(crate) fn search_entries(&self, pack: i64) -> Result<Vec<SearchEntry>> {
        Ok(self.0.prepare_cached(
            "SELECT e.chunk_id,e.enc_id,pe.offset,c.hash,c.size,e.key_id,e.seq,e.codec,e.enc_len,e.enc_hash
             FROM catalog.PackEntries pe CROSS JOIN catalog.Encodings e USING(enc_id)
             CROSS JOIN wanted w USING(chunk_id) CROSS JOIN catalog.Chunks c USING(chunk_id)
             WHERE pe.pack_id=?1 AND NOT w.found ORDER BY pe.offset"
        )?.query_map([pack],entry)?.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn stage_chunk(&self, place: &SearchEntry, bytes: &[u8]) -> Result<()> {
        #[cfg(test)]
        if FULL_SEARCH.try_with(|()| ()).is_ok() {
            let pages: u32 = self
                .0
                .pragma_query_value(None, "page_count", |r| r.get(0))?;
            self.0.pragma_update(None, "max_page_count", pages)?;
        }
        self.0
            .prepare_cached(
                "INSERT INTO saved SELECT chunk_id,?2,?3 FROM wanted
                             WHERE chunk_id=?1 AND NOT found",
            )?
            .execute(params![place.chunk, place.encoding, bytes])?;
        Ok(())
    }

    pub(crate) fn staged_bytes(&self) -> Result<u64> {
        Ok(self
            .0
            .query_one("SELECT size FROM batch", [], |row| row.get::<_, i64>(0))?
            .try_into()?)
    }

    pub(crate) fn release_bytes(&self, through: i64) -> Result<()> {
        self.0
            .execute("DELETE FROM saved WHERE chunk_id<=?1", [through])?;
        self.0.execute(
            "UPDATE batch SET size=coalesce((SELECT sum(length(bytes)) FROM saved),0)",
            [],
        )?;
        Ok(())
    }

    pub(crate) fn unsearched(&self, after: i64) -> Result<()> {
        self.0.execute(
            "UPDATE wanted SET uncertain=1 WHERE chunk_id IN (
            SELECT e.chunk_id FROM places p CROSS JOIN catalog.PackEntries pe USING(pack_id)
            CROSS JOIN catalog.Encodings e USING(enc_id) WHERE p.pack_id>?1)",
            [after],
        )?;
        Ok(())
    }

    pub(crate) fn next_saved(&self, after: i64) -> Result<Option<(SearchEntry, Vec<u8>)>> {
        Ok(self.0.prepare_cached(
            "SELECT s.chunk_id,e.enc_id,0,c.hash,c.size,e.key_id,e.seq,e.codec,e.enc_len,e.enc_hash,s.bytes
             FROM saved s CROSS JOIN catalog.Encodings e ON e.enc_id=s.winner AND e.chunk_id=s.chunk_id
             CROSS JOIN catalog.Chunks c ON c.chunk_id=s.chunk_id
             WHERE s.chunk_id>?1 ORDER BY s.chunk_id LIMIT 1"
        )?.query_row([after],|row| Ok((entry(row)?,row.get(10)?))).optional()?)
    }

    pub(crate) fn uncertain_chunk(&self, chunk: i64) -> Result<()> {
        self.0
            .prepare_cached("UPDATE wanted SET uncertain=1 WHERE chunk_id=?1")?
            .execute([chunk])?;
        Ok(())
    }

    pub(crate) fn search_results(
        &self,
        after: i64,
        accepted: bool,
    ) -> Result<Vec<(i64, bool, bool)>> {
        Ok(self
            .0
            .prepare_cached(
                "SELECT chunk_id,found,uncertain OR unmapped
                 FROM wanted WHERE chunk_id>?1 AND accepted=?2 ORDER BY chunk_id LIMIT 128",
            )?
            .query_map(params![after, accepted], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn unmapped(&self, accepted: bool) -> Result<u64> {
        Ok(self
            .0
            .query_one(
                "SELECT count(*) FROM wanted WHERE unmapped AND accepted=?1",
                [accepted],
                |r| r.get::<_, i64>(0),
            )?
            .try_into()?)
    }

    pub(crate) fn describes(&self, hash: PackHash) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM catalog.Packs WHERE hash=?1)")?
            .query_one([hash.as_bytes().as_slice()], |row| row.get(0))?)
    }

    pub(crate) fn start_versions(&self) -> Result<()> {
        self.0.execute("DELETE FROM seen_versions", [])?;
        Ok(())
    }

    pub(crate) fn first_version(&self, id: &str) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached("INSERT OR IGNORE INTO seen_versions VALUES(?1)")?
            .execute([id])?
            != 0)
    }
}
