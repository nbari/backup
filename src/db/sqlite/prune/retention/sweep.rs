use crate::db::sqlite::check::pages;
use anyhow::Result;
use rusqlite::{Transaction, params};

const CHILD_PAGE: u16 = 4096;

const EXPIRED_CHILDREN: &[&str] = &[
    "DELETE FROM UnreadRoots WHERE version_id = ?1 AND path IN (
         SELECT path FROM UnreadRoots WHERE version_id = ?1 LIMIT ?2
     )",
    "DELETE FROM MountPoints WHERE version_id = ?1 AND path IN (
         SELECT path FROM MountPoints WHERE version_id = ?1 LIMIT ?2
     )",
    "DELETE FROM HeldVersions WHERE version_id = ?1 AND dest_id IN (
         SELECT dest_id FROM HeldVersions WHERE version_id = ?1 LIMIT ?2
     )",
];

const DELETE_MANIFEST: &str = "DELETE FROM ContentChunks WHERE content_id = ?1 AND seq IN (
    SELECT seq FROM ContentChunks WHERE content_id = ?1 LIMIT ?2
)";

const DELETE_WRAPS: &str = "DELETE FROM KeyWraps WHERE key_id = ?1 AND recipient_id IN (
    SELECT recipient_id FROM KeyWraps WHERE key_id = ?1 LIMIT ?2
)";

pub(super) fn history(tx: &Transaction<'_>) -> Result<bool> {
    crate::db::sqlite::images::expiry::retention(tx)?;
    let mut changed = false;
    let mut remember = tx.prepare(
        "INSERT INTO PrunedVersions (version_id, created_gen)
         SELECT version_id, created_gen FROM Versions
         WHERE version_id IN (
             SELECT version_id FROM mark.Expired WHERE version_id BETWEEN ?1 AND ?2
         )",
    )?;
    let mut expire = tx.prepare(
        "DELETE FROM Versions
         WHERE version_id IN (
             SELECT version_id FROM mark.Expired WHERE version_id BETWEEN ?1 AND ?2
         )",
    )?;
    for sql in EXPIRED_CHILDREN {
        changed |= delete_children(tx, "SELECT version_id FROM mark.Expired", sql)?;
    }
    pages(tx, "mark.Expired", "version_id", |first, last| {
        remember.execute(params![first, last])?;
        changed |= expire.execute(params![first, last])? != 0;
        Ok(())
    })?;
    Ok(changed)
}

// One parent can have arbitrarily many children. Bound the keys gathered
// by the delete itself, even when the parent is already in a limited page.
fn delete_children(tx: &Transaction<'_>, parents: &str, sql: &str) -> Result<bool> {
    let mut parents = tx.prepare(parents)?;
    let mut rows = parents.query([])?;
    let mut delete = tx.prepare(sql)?;
    let mut changed = false;
    while let Some(row) = rows.next()? {
        let parent: i64 = row.get(0)?;
        loop {
            let count = delete.execute(params![parent, CHILD_PAGE])?;
            changed |= count != 0;
            if count < usize::from(CHILD_PAGE) {
                break;
            }
        }
    }
    Ok(changed)
}

pub(super) fn unreferenced(tx: &Transaction<'_>) -> Result<bool> {
    super::super::super::check::pack_and_content_counters(tx)?;
    let lost = tx.execute(
        "DELETE FROM LostChunks WHERE chunk_id NOT IN (SELECT chunk_id FROM mark.LiveChunks)",
        [],
    )?;
    let mut changed = delete_children(
        tx,
        "SELECT content_id FROM Contents AS c WHERE NOT EXISTS (
             SELECT 1 FROM mark.LiveContents AS live WHERE live.content_id = c.content_id
         )",
        DELETE_MANIFEST,
    )?;
    // Each range contains at most one row per ID in its table.

    for (table, id, statements) in SWEEP {
        pages(tx, table, id, |first, last| {
            for sql in *statements {
                changed |= tx.prepare_cached(sql)?.execute(params![first, last])? != 0;
            }
            Ok(())
        })?;
    }
    changed |= tx.execute(
        "DELETE FROM Names WHERE name_id NOT IN (
             SELECT user_name_id FROM Entries WHERE user_name_id IS NOT NULL
             UNION SELECT group_name_id FROM Entries WHERE group_name_id IS NOT NULL
         )",
        [],
    )? != 0;
    changed |= delete_children(tx, "SELECT key_id FROM Keys WHERE retired", DELETE_WRAPS)?;
    Ok(changed || lost != 0)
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
        "AttributeSets",
        "set_id",
        &[
            "DELETE FROM AttributeSets WHERE set_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
                 SELECT 1 FROM Entries WHERE attrs_id = AttributeSets.set_id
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
        &["UPDATE Keys SET retired = 1 WHERE key_id BETWEEN ?1 AND ?2
           AND retired = 0 AND kind = 'pack'
           AND NOT EXISTS (SELECT 1 FROM Encodings WHERE key_id = Keys.key_id)"],
    ),
    (
        "Chunks",
        "chunk_id",
        &["DELETE FROM Chunks WHERE chunk_id BETWEEN ?1 AND ?2
           AND NOT EXISTS (SELECT 1 FROM ContentChunks WHERE chunk_id = Chunks.chunk_id)
           AND NOT EXISTS (SELECT 1 FROM Contents WHERE form = 1 AND chunk_id = Chunks.chunk_id)
           AND NOT EXISTS (SELECT 1 FROM Encodings WHERE chunk_id = Chunks.chunk_id)"],
    ),
];

#[test]
fn retention_child_deletes_bound_the_keys_before_collecting_rowids() -> Result<()> {
    use crate::db::sqlite::SqliteCatalog;

    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let conn = catalog.pool.get()?;
    for sql in EXPIRED_CHILDREN
        .iter()
        .copied()
        .chain([DELETE_MANIFEST, DELETE_WRAPS])
    {
        let mut stmt = conn.prepare(&format!("EXPLAIN {sql}"))?;
        let mut rows = stmt.query(params![1, CHILD_PAGE])?;
        let mut limit_register = None;
        let mut limited = false;
        while let Some(row) = rows.next()? {
            match row.get_ref(1)?.as_str()? {
                "Variable" if row.get::<_, i64>(2)? == 2 => {
                    limit_register = Some(row.get::<_, i64>(3)?);
                }
                "Integer" if row.get::<_, i64>(2)? == i64::from(CHILD_PAGE) => {
                    limit_register = Some(row.get::<_, i64>(3)?);
                }
                "DecrJumpZero" if limit_register == Some(row.get(2)?) => limited = true,
                "RowSetAdd" => assert!(limited, "rowids collected before applying LIMIT: {sql}"),
                _ => {}
            }
        }
        assert!(limited, "child selection has no limit: {sql}");
    }
    Ok(())
}
