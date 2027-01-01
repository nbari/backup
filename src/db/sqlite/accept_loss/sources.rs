use super::{Plan, REFERENCES};
use crate::{
    db::sqlite::{joined_path, pack_supply::RepairAttribute},
    utils::chunk::ChunkHash,
};
use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use std::path::PathBuf;

pub(crate) struct Cut {
    pub accepted: bool,
    pub row: i64,
    pub chunk: i64,
    pub hash: ChunkHash,
    pub size: u32,
    pub offset: i64,
    pub path: PathBuf,
    pub attribute: Option<RepairAttribute>,
}

impl Plan {
    pub(crate) fn start_sources(&self) -> Result<()> {
        self.0.execute_batch(
            "CREATE TABLE IF NOT EXISTS sought(chunk_id INTEGER PRIMARY KEY);
            DELETE FROM sought; DROP TABLE IF EXISTS main.cuts;",
        )?;
        Ok(())
    }

    pub(crate) fn seek(&self, chunk: i64) -> Result<()> {
        self.0
            .prepare_cached("INSERT INTO sought VALUES(?1)")?
            .execute([chunk])?;
        Ok(())
    }

    // Closed entries matter too: a deleted name can be back on disk.
    // Keep the offsets, not the values, and group all aliases of a chunk.
    pub(crate) fn cuts(&self) -> Result<()> {
        self.0.execute_batch(&format!(
            "CREATE TABLE cuts AS {REFERENCES}
            SELECT r.* FROM refs r JOIN LiveEntries l USING(entry_id)
            ORDER BY r.chunk_id,r.entry_id,r.item,r.offset;",
        ))?;
        Ok(())
    }

    pub(crate) fn next_cut(&self, after: i64) -> Result<Option<Cut>> {
        Ok(self
            .0
            .prepare_cached(
                "SELECT r.rowid,r.chunk_id,c.hash,c.size,r.offset,
                p.path,e.name,e.attrs_id,r.item,e.entry_id,e.kind='dir',e.attrs_system,
                EXISTS(SELECT 1 FROM LostChunks l WHERE l.chunk_id=r.chunk_id)
            FROM cuts r CROSS JOIN Chunks c USING(chunk_id) CROSS JOIN Entries e USING(entry_id)
            CROSS JOIN Paths p USING(path_id) WHERE r.rowid>?1 ORDER BY r.rowid LIMIT 1",
            )?
            .query_row(params![after], |r| {
                let path = joined_path(r.get(5)?, r.get(6)?);
                let attribute = if let Some(item) = r.get(8)? {
                    Some(RepairAttribute {
                        cursor: (r.get(7)?, item, r.get(9)?),
                        path: path.clone(),
                        directory: r.get(10)?,
                        system: r.get(11)?,
                    })
                } else {
                    None
                };
                Ok(Cut {
                    accepted: r.get(12)?,
                    row: r.get(0)?,
                    chunk: r.get(1)?,
                    hash: ChunkHash::from_bytes(r.get(2)?),
                    size: r.get(3)?,
                    offset: r.get(4)?,
                    path,
                    attribute,
                })
            })
            .optional()?)
    }
}
