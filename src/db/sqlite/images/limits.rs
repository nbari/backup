use anyhow::Result;
use rusqlite::{Connection, params};

use crate::format1::image::RESOLVED_PATH;

pub(super) const PATH_BYTES: usize = 65_536;

/// The image has one number for why a path was not read, the kind of the
/// working catalog in it: -2 is a path that vanished, and `-3 - errno` a volume
/// that was mounted before and was missing. The rebuild takes them apart.
pub(super) fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TEMP TABLE OmittedEntries(entry_id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE LimitVersions(version_id INTEGER PRIMARY KEY);
         CREATE TEMP TABLE LimitUnread(
           version_id INTEGER,path BLOB,subtree INTEGER,reason_code INTEGER,
           PRIMARY KEY(version_id,path)
         ) WITHOUT ROWID;
         CREATE TEMP VIEW ArchiveUnread AS
           SELECT version_id,path,subtree,
             CASE WHEN reason_code<0 THEN reason_code WHEN unread_kind=1 THEN -2
                  WHEN unread_kind=2 THEN -3-reason_code ELSE reason_code END AS reason_code,
             detail FROM main.UnreadRoots WHERE length(path)<=65536
           UNION ALL
           SELECT l.version_id,l.path,l.subtree,l.reason_code,NULL FROM LimitUnread l
           WHERE NOT EXISTS (SELECT 1 FROM main.UnreadRoots u
                WHERE u.version_id=l.version_id AND u.path=l.path);
         INSERT INTO OmittedEntries
         SELECT e.entry_id FROM main.Entries e CROSS JOIN main.Paths p USING(path_id)
         WHERE length(p.path)+length(e.name)+(length(p.path)>1 AND e.name<>x'')>65536
            OR length(e.target)>65536;",
    )?;
    let mut entries = db.prepare(&format!(
        "SELECT e.first_version,d.last_version,{RESOLVED_PATH}
         FROM temp.OmittedEntries o CROSS JOIN main.Entries e USING(entry_id)
         CROSS JOIN main.Paths p USING(path_id) LEFT JOIN main.Ends d USING(entry_id)"
    ))?;
    let mut insert = db.prepare(
        "INSERT INTO temp.LimitUnread SELECT version_id,?3,?4,?5 FROM main.Versions
         WHERE completed_at IS NOT NULL AND version_id BETWEEN ?1 AND ?2
         ON CONFLICT(version_id,path) DO UPDATE SET subtree=max(subtree,excluded.subtree),reason_code=min(reason_code,excluded.reason_code)",
    )?;
    let mut rows = entries.query([])?;
    while let Some(row) = rows.next()? {
        let first: i64 = row.get(0)?;
        let last: Option<i64> = row.get(1)?;
        let path = row.get_ref(2)?.as_blob()?;
        let fitting = fit(path);
        let ancestor = fitting.len() != path.len();
        insert.execute(params![
            first,
            last.unwrap_or(i64::MAX),
            fitting,
            ancestor,
            -i32::from(ancestor)
        ])?;
    }
    let mut oversized = db.prepare(
        "SELECT version_id,path FROM main.UnreadRoots WHERE length(path)>65536
         UNION ALL
         SELECT version_id,path FROM main.MountPoints WHERE length(path)>65536
         UNION ALL
         SELECT v.version_id,s.path FROM main.Sources s CROSS JOIN main.Versions v
         WHERE length(s.path)>65536 AND v.version_id=(SELECT max(version_id) FROM main.Versions
             WHERE completed_at IS NOT NULL)",
    )?;
    let mut rows = oversized.query([])?;
    let mut add = db.prepare(
        "INSERT INTO temp.LimitUnread VALUES (?1,?2,1,-1)
        ON CONFLICT(version_id,path) DO UPDATE SET subtree=1,reason_code=-1",
    )?;
    while let Some(row) = rows.next()? {
        add.execute(params![
            row.get::<_, i64>(0)?,
            fit(row.get_ref(1)?.as_blob()?)
        ])?;
    }
    db.execute(
        "INSERT OR IGNORE INTO temp.LimitVersions SELECT version_id FROM temp.LimitUnread",
        [],
    )?;
    Ok(())
}

fn fit(path: &[u8]) -> &[u8] {
    let Some(prefix) = path.get(..PATH_BYTES) else {
        return path;
    };
    let end = if path.get(PATH_BYTES) == Some(&b'/') {
        PATH_BYTES
    } else {
        prefix.iter().rposition(|&b| b == b'/').unwrap_or(0).max(1)
    };
    prefix.get(..end).unwrap_or(b"/")
}
