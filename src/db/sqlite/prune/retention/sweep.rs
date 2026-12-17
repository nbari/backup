use crate::db::sqlite::check::pages;
use anyhow::Result;
use rusqlite::{Transaction, params};

pub(super) fn history(tx: &Transaction<'_>) -> Result<bool> {
    let mut changed = false;
    let mut expire = tx.prepare(
        "UPDATE Versions SET completed_at = NULL, pruned = 1
         WHERE version_id IN (
             SELECT version_id FROM mark.Expired WHERE version_id BETWEEN ?1 AND ?2
         )",
    )?;
    pages(tx, "mark.Expired", "version_id", |first, last| {
        for table in ["UnreadRoots", "MountPoints", "HeldVersions"] {
            tx.prepare_cached(&format!(
                "DELETE FROM {table} WHERE version_id IN (
                     SELECT version_id FROM mark.Expired WHERE version_id BETWEEN ?1 AND ?2
                 )"
            ))?
            .execute(params![first, last])?;
        }
        changed |= expire.execute(params![first, last])? != 0;
        Ok(())
    })?;
    Ok(changed)
}

pub(super) fn unreferenced(tx: &Transaction<'_>) -> Result<bool> {
    // Bound row-id lists SQLite may collect while deleting a batch. A
    // manifest itself can be larger, and its table is stored without rowids.
    let mut changed = false;
    for (table, id, statements) in SWEEP {
        pages(tx, table, id, |first, last| {
            for sql in *statements {
                changed |= tx.prepare_cached(sql)?.execute(params![first, last])? != 0;
            }
            Ok(())
        })?;
    }
    Ok(changed)
}

const SWEEP: &[(&str, &str, &[&str])] = &[
    (
        "Entries",
        "entry_id",
        &[
            "DELETE FROM StatCache WHERE entry_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM mark.LiveEntries AS e WHERE e.entry_id = StatCache.entry_id
         )",
            "DELETE FROM Entries WHERE entry_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM mark.LiveEntries AS e WHERE e.entry_id = Entries.entry_id
         )",
        ],
    ),
    (
        "Paths",
        "path_id",
        &[
            "DELETE FROM Paths WHERE path_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM Entries WHERE path_id = Paths.path_id
         )",
        ],
    ),
    (
        "LinkGroups",
        "link_group",
        &[
            "DELETE FROM LinkGroups WHERE link_group BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM Entries WHERE link_group = LinkGroups.link_group
         )",
        ],
    ),
    (
        "Contents",
        "content_id",
        &[
            "DELETE FROM ContentChunks WHERE content_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM mark.LiveContents AS c WHERE c.content_id = ContentChunks.content_id
         )",
            "DELETE FROM Contents WHERE content_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM mark.LiveContents AS c WHERE c.content_id = Contents.content_id
         )",
        ],
    ),
    // Any map still on record pins all of its encodings, even when the
    // copy is retiring or an intent or repair still needs the map.
    (
        "Encodings",
        "enc_id",
        &[
            "DELETE FROM Encodings WHERE enc_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
             SELECT 1 FROM PackEntries WHERE enc_id = Encodings.enc_id
         )",
        ],
    ),
    (
        "Keys",
        "key_id",
        &[
            "UPDATE Keys SET retired = 1 WHERE key_id BETWEEN ?1 AND ?2
           AND retired = 0 AND kind = 'pack'
           AND NOT EXISTS (SELECT 1 FROM Encodings WHERE key_id = Keys.key_id)",
            "DELETE FROM KeyWraps WHERE key_id BETWEEN ?1 AND ?2
           AND (SELECT retired FROM Keys WHERE key_id = KeyWraps.key_id) = 1",
        ],
    ),
    (
        "Chunks",
        "chunk_id",
        &["DELETE FROM Chunks WHERE chunk_id BETWEEN ?1 AND ?2
           AND NOT EXISTS (SELECT 1 FROM ContentChunks WHERE chunk_id = Chunks.chunk_id)
           AND NOT EXISTS (SELECT 1 FROM Encodings WHERE chunk_id = Chunks.chunk_id)"],
    ),
];
