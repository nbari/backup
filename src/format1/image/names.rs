use rusqlite::{Connection, params};
use subtle::ConstantTimeEq as _;

use super::{
    HeadBinding, Result, checked, database::prepare, liveness, refuse, reject, require, sql,
};

const MAX_GENERATION: u64 = 1 << 62;
const ZERO: [u8; 32] = [0; 32];

/// Expand a directory path and a single component without decoding either.
pub(crate) const RESOLVED_PATH: &str = "
    CAST(CASE WHEN e.name=x'' THEN p.path
              WHEN p.path=x'2f' THEN p.path || e.name
              ELSE p.path || x'2f' || e.name END AS BLOB)";

pub(super) fn check(db: &Connection) -> Result<()> {
    sql(db.execute_batch("BEGIN"))?;
    versions(db)?;
    paths(db)?;
    names(db)?;
    entries(db)?;
    ends(db)?;
    unread_roots(db)?;
    link_groups(db)?;
    mount_points(db)?;
    publications(db)?;
    version_numbers(db)?;
    liveness::live_entries(db)?;
    entry_references(db)?;
    entry_systems(db)?;
    path_intervals(db)?;
    sql(db.execute_batch("COMMIT"))?;
    Ok(())
}

fn versions(db: &Connection) -> Result<()> {
    reject(
        db,
        "Versions",
        "row bounds",
        "
        SELECT 1 FROM n.Versions WHERE version_id<=0 OR pinned NOT IN (0,1)
          OR system NOT IN ('linux','freebsd','macos')
          OR min(files_read,files_carried,files_unread,files_torn,meta_omitted)<0",
    )?;
    reject(
        db,
        "Versions",
        "completion requires scan",
        "
        SELECT 1 FROM n.Versions WHERE completed_at IS NOT NULL AND scanned_at IS NULL",
    )?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE VersionLabels(label TEXT PRIMARY KEY) WITHOUT ROWID;
        INSERT INTO VersionLabels SELECT label FROM n.Versions WHERE label IS NOT NULL;
        DROP TABLE VersionLabels;",
        ),
        "Versions",
        "unique labels",
    )?;
    completed(db)
}

fn completed(db: &Connection) -> Result<()> {
    sql(db.execute_batch(
        "
        CREATE TABLE Completed(version_id INTEGER PRIMARY KEY, system TEXT, next_other INTEGER);
    ",
    ))?;
    let mut scan = sql(prepare(db, "
        SELECT version_id,system FROM n.Versions WHERE completed_at IS NOT NULL ORDER BY version_id DESC
    "))?;
    let mut insert = sql(prepare(db, "INSERT INTO Completed VALUES(?,?,?)"))?;
    let mut rows = sql(scan.query([]))?;
    let mut previous: Option<(i64, String)> = None;
    let mut boundary = None;
    while let Some(row) = sql(rows.next())? {
        let version: i64 = sql(row.get(0))?;
        let system: String = sql(row.get(1))?;
        if let Some((id, last)) = &previous
            && system != *last
        {
            boundary = Some(*id);
        }
        sql(insert.execute(params![version, system, boundary]))?;
        previous = Some((version, system));
    }
    Ok(())
}

pub(super) fn path_rows(db: &Connection, table: &'static str, source: &str) -> Result<()> {
    reject(
        db,
        table,
        "absolute byte path",
        &format!(
            "
        SELECT 1 FROM {source} WHERE path<>x'2f' AND (
          substr(path,1,1)<>x'2f' OR substr(path,-1)=x'2f' OR instr(path,x'00')>0
          OR instr(path,x'2f2f')>0 OR instr(path,x'2f2e2f')>0
          OR instr(path,x'2f2e2e2f')>0 OR substr(path,-2)=x'2f2e' OR substr(path,-3)=x'2f2e2e'
        )"
        ),
    )
}

fn paths(db: &Connection) -> Result<()> {
    reject(
        db,
        "Paths",
        "positive ID",
        "SELECT 1 FROM n.Paths WHERE path_id<=0",
    )?;
    path_rows(db, "Paths", "n.Paths")
}

fn names(db: &Connection) -> Result<()> {
    reject(
        db,
        "Names",
        "ID and kind",
        "
        SELECT 1 FROM n.Names WHERE name_id<=0 OR kind NOT IN ('user','group')",
    )?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE NameKeys(kind TEXT,name BLOB,PRIMARY KEY(kind,name)) WITHOUT ROWID;
        INSERT INTO NameKeys SELECT kind,name FROM n.Names;
        DROP TABLE NameKeys;",
        ),
        "Names",
        "unique names",
    )?;
    Ok(())
}

fn ends(db: &Connection) -> Result<()> {
    reject(
        db,
        "Ends",
        "positive IDs",
        "SELECT 1 FROM n.Ends WHERE min(last_version,entry_id)<=0",
    )?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE EndByEntry(entry_id INTEGER PRIMARY KEY,last_version INTEGER NOT NULL);
        INSERT INTO EndByEntry SELECT entry_id,last_version FROM n.Ends;
    ",
        ),
        "Ends",
        "one end per entry",
    )?;
    reject(db, "Ends", "end precedes start", "
        SELECT 1 FROM EndByEntry d JOIN n.Entries e USING(entry_id) WHERE d.last_version<e.first_version
    ")
}

fn entries(db: &Connection) -> Result<()> {
    reject(
        db,
        "Entries",
        "ID bounds",
        "
        SELECT 1 FROM n.Entries WHERE min(entry_id,path_id,first_version)<=0
          OR content_id<=0 OR user_name_id<=0 OR group_name_id<=0 OR link_group<=0 OR attrs_id<=0",
    )?;
    reject(db, "Entries", "kind", "
        SELECT 1 FROM n.Entries WHERE kind NOT IN ('file','dir','symlink','fifo','socket','char','block')")?;
    reject(
        db,
        "Entries",
        "byte name component",
        "
        SELECT 1 FROM n.Entries WHERE name IN (x'2e',x'2e2e') OR instr(name,x'2f')>0
          OR instr(name,x'00')>0 OR (name=x'' AND kind<>'dir')",
    )?;
    reject(db, "Entries", "file fields", "
        SELECT 1 FROM n.Entries WHERE (kind='file')<>(content_id IS NOT NULL)
          OR (kind='file')<>(size IS NOT NULL) OR size<0 OR (kind<>'file' AND link_group IS NOT NULL)")?;
    reject(
        db,
        "Entries",
        "symlink target",
        "
        SELECT 1 FROM n.Entries WHERE (kind='symlink')<>(target IS NOT NULL)
          OR target=x'' OR instr(target,x'00')>0",
    )?;
    reject(
        db,
        "Entries",
        "device numbers",
        "
        SELECT 1 FROM n.Entries WHERE (kind IN ('char','block'))<>(rdev_major IS NOT NULL)
          OR (kind IN ('char','block'))<>(rdev_minor IS NOT NULL)
          OR rdev_major NOT BETWEEN 0 AND 4294967295 OR rdev_minor NOT BETWEEN 0 AND 4294967295",
    )?;
    reject(
        db,
        "Entries",
        "mode and owners",
        "
        SELECT 1 FROM n.Entries WHERE mode NOT BETWEEN 0 AND 4095
          OR uid NOT BETWEEN 0 AND 4294967295 OR gid NOT BETWEEN 0 AND 4294967295",
    )?;
    reject(
        db,
        "Entries",
        "timestamps",
        "
        SELECT 1 FROM n.Entries WHERE mtime_nsec NOT BETWEEN 0 AND 999999999
          OR btime_nsec NOT BETWEEN 0 AND 999999999 OR (btime_sec IS NULL)<>(btime_nsec IS NULL)",
    )?;
    reject(db, "Entries", "read state", "
        SELECT 1 FROM n.Entries WHERE state NOT BETWEEN 0 AND 3 OR (state IN (1,3) AND kind<>'file')")?;
    reject(
        db,
        "Entries",
        "metadata states",
        "
        SELECT 1 FROM n.Entries WHERE min(attrs_state,acl_state,flags_state)<0
          OR max(attrs_state,acl_state,flags_state)>4",
    )?;
    reject(
        db,
        "Entries",
        "metadata references",
        "
        SELECT 1 FROM n.Entries WHERE (flags_state=1)<>(flags IS NOT NULL)
          OR (attrs_id IS NOT NULL AND attrs_state NOT IN (1,3) AND acl_state NOT IN (1,3))
          OR (attrs_id IS NULL AND (attrs_state=1 OR acl_state=1))",
    )
}

fn unread_roots(db: &Connection) -> Result<()> {
    path_rows(db, "UnreadRoots", "n.UnreadRoots")?;
    reject(
        db,
        "UnreadRoots",
        "version and subtree",
        "
        SELECT 1 FROM n.UnreadRoots r LEFT JOIN n.Versions v USING(version_id)
        WHERE v.version_id IS NULL OR r.subtree NOT IN (0,1)",
    )
}

fn link_groups(db: &Connection) -> Result<()> {
    reject(
        db,
        "LinkGroups",
        "positive IDs",
        "
        SELECT 1 FROM n.LinkGroups WHERE min(link_group,first_version)<=0",
    )
}

fn mount_points(db: &Connection) -> Result<()> {
    path_rows(db, "MountPoints", "n.MountPoints")?;
    reject(
        db,
        "MountPoints",
        "version reference",
        "
        SELECT 1 FROM n.MountPoints m LEFT JOIN n.Versions v USING(version_id)
        WHERE v.version_id IS NULL",
    )
}

fn publications(db: &Connection) -> Result<()> {
    reject(
        db,
        "Publications",
        "row bounds",
        "
        SELECT 1 FROM n.Publications WHERE gen NOT BETWEEN 1 AND 4611686018427387904
          OR latest_version<0 OR term NOT BETWEEN 1 AND 4294967295
          OR epoch NOT BETWEEN 1 AND 4294967295 OR image_commitment=zeroblob(32)",
    )?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE Commitments(commitment BLOB PRIMARY KEY,gen INTEGER) WITHOUT ROWID;
        INSERT INTO Commitments SELECT image_commitment,gen FROM n.Publications;
    ",
        ),
        "Publications",
        "unique commitments",
    )?;
    reject(
        db,
        "Publications",
        "parent must precede child",
        "
        SELECT 1 FROM n.Publications p LEFT JOIN Commitments a ON a.commitment=p.parent
        WHERE (a.gen IS NOT NULL AND a.gen>=p.gen)
           OR (a.gen IS NULL AND p.gen<>(SELECT min(gen) FROM n.Publications))",
    )
}

fn version_numbers(db: &Connection) -> Result<()> {
    let high: i64 = sql(db.query_one(
        "SELECT value FROM n.Meta WHERE name='highwater/Versions'",
        [],
        |row| row.get(0),
    ))?;
    for (table, column) in [
        ("Entries", "first_version"),
        ("Ends", "last_version"),
        ("LinkGroups", "first_version"),
        ("Publications", "latest_version"),
    ] {
        let mut stmt = sql(prepare(
            db,
            &format!("SELECT 1 FROM n.{table} WHERE {column}>? LIMIT 1"),
        ))?;
        let mut rows = sql(stmt.query([high]))?;
        require(sql(rows.next())?.is_none(), table, "version number")?;
    }
    Ok(())
}

pub(super) fn check_head(db: &Connection, head: &HeadBinding) -> Result<()> {
    require(
        (1..=MAX_GENERATION).contains(&head.generation),
        "Publications",
        "head generation",
    )?;
    let latest: i64 = sql(db.query_row(
        "SELECT coalesce(max(version_id),0) FROM Completed",
        [],
        |r| r.get(0),
    ))?;
    require(
        Ok(head.version) == u64::try_from(latest),
        "Versions",
        "head version",
    )?;
    let mut stmt = sql(prepare(
        db,
        "
        SELECT gen,image_commitment FROM n.Publications ORDER BY gen DESC LIMIT 1
    ",
    ))?;
    let mut rows = sql(stmt.query([]))?;
    let parent = if let Some(row) = sql(rows.next())? {
        let generation: i64 = sql(row.get(0))?;
        require(
            u64::try_from(generation).is_ok_and(|generation| generation < head.generation),
            "Publications",
            "head generation",
        )?;
        sql(row.get_ref(1).and_then(|v| Ok(v.as_blob()?)))?
    } else {
        &ZERO
    };
    require(
        bool::from(parent.ct_eq(&head.parent)),
        "Publications",
        "head parent",
    )?;
    let duplicate = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM Commitments WHERE commitment=?)",
        [head.commitment],
        |r| r.get::<_, bool>(0),
    ))?;
    require(!duplicate, "Publications", "head commitment")
}

fn entry_references(db: &Connection) -> Result<()> {
    reject(
        db,
        "Entries",
        "live path reference",
        "
        SELECT 1 FROM LiveEntries l JOIN n.Entries e USING(entry_id)
        LEFT JOIN n.Paths p USING(path_id) WHERE p.path_id IS NULL",
    )?;
    reject(
        db,
        "Entries",
        "live owner name reference",
        "
        SELECT 1 FROM LiveEntries l JOIN n.Entries e USING(entry_id)
        LEFT JOIN n.Names u ON u.name_id=e.user_name_id
        LEFT JOIN n.Names g ON g.name_id=e.group_name_id
        WHERE (e.user_name_id IS NOT NULL AND u.kind IS NOT 'user')
           OR (e.group_name_id IS NOT NULL AND g.kind IS NOT 'group')",
    )?;
    reject(db, "Entries", "live link group reference", "
        SELECT 1 FROM LiveEntries l JOIN n.Entries e USING(entry_id)
        LEFT JOIN n.LinkGroups g USING(link_group)
        WHERE e.link_group IS NOT NULL AND (g.link_group IS NULL OR g.first_version>e.first_version)")
}

fn entry_systems(db: &Connection) -> Result<()> {
    reject(
        db,
        "Entries",
        "one system per entry",
        "
        SELECT 1 FROM LiveEntries WHERE next_other<=last",
    )
}

fn path_intervals(db: &Connection) -> Result<()> {
    reject(
        db,
        "Entries",
        "resolved path length",
        "
        SELECT 1 FROM LiveEntries l CROSS JOIN n.Entries e USING(entry_id)
        CROSS JOIN n.Paths p USING(path_id)
        WHERE e.name<>x'' AND octet_length(p.path)+octet_length(e.name)+(octet_length(p.path)>1)>65536",
    )?;
    sql(db.execute_batch(
        "
        CREATE TABLE PathIntervals(path_id INTEGER,name BLOB,first INTEGER,entry INTEGER,last INTEGER,
                                   PRIMARY KEY(path_id,name,first,entry)) WITHOUT ROWID;
        INSERT INTO PathIntervals
            SELECT e.path_id,e.name,l.first_kept,e.entry_id,l.last
            FROM LiveEntries l JOIN n.Entries e USING(entry_id);
    ",
    ))?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE PathKeys(path BLOB PRIMARY KEY,path_id INTEGER) WITHOUT ROWID;
        INSERT INTO PathKeys SELECT path,path_id FROM n.Paths p
            WHERE EXISTS(SELECT 1 FROM PathIntervals i WHERE i.path_id=p.path_id);",
        ),
        "Paths",
        "unique paths",
    )?;
    {
        let mut stmt = sql(prepare(
            db,
            "SELECT path_id,name,first,last FROM PathIntervals ORDER BY path_id,name,first,entry",
        ))?;
        let mut rows = sql(stmt.query([]))?;
        let (mut path_id, mut name, mut end) = (0_i64, Vec::new(), 0_i64);
        while let Some(row) = sql(rows.next())? {
            let id: i64 = sql(row.get(0))?;
            let component = sql(row.get_ref(1).and_then(|v| Ok(v.as_blob()?)))?;
            let first: i64 = sql(row.get(2))?;
            if id == path_id && component == name {
                require(first > end, "Entries", "overlapping live path")?;
            } else {
                path_id = id;
                name.clear();
                name.extend_from_slice(component);
            }
            end = sql(row.get(3))?;
        }
    }
    root_aliases(db)?;
    sql(db.execute_batch("DROP TABLE PathIntervals; DROP TABLE PathKeys;"))?;
    Ok(())
}

fn root_aliases(db: &Connection) -> Result<()> {
    // The only possible alias is a directory stored under its full path
    // with an empty name. Split each such path once, without expanding
    // the paths of ordinary entries or copying a path per interval.
    let mut roots = sql(prepare(
        db,
        "
        SELECT p.path_id,p.path FROM n.Paths p WHERE
          EXISTS(SELECT 1 FROM PathIntervals i WHERE i.path_id=p.path_id AND i.name=x'')
    ",
    ))?;
    let mut aliases = sql(prepare(
        db,
        "
        SELECT 1 FROM PathIntervals a
        WHERE a.path_id=?1 AND a.name=x'' AND a.first<=(
            SELECT b.last FROM PathIntervals b
            WHERE b.path_id=(SELECT path_id FROM PathKeys WHERE path=?2)
              AND b.name=?3 AND b.first<=a.last
            ORDER BY b.first DESC,b.entry DESC LIMIT 1
        ) LIMIT 1
    ",
    ))?;
    let mut rows = sql(roots.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let id: i64 = sql(row.get(0))?;
        let path = sql(row.get_ref(1).and_then(|v| Ok(v.as_blob()?)))?;
        if path == b"/" {
            continue;
        }
        let mut components = path.rsplitn(2, |byte| *byte == b'/');
        let name = components
            .next()
            .ok_or(refuse("Paths", "absolute byte path"))?;
        let parent = match components.next() {
            Some([]) => b"/".as_slice(),
            Some(parent) => parent,
            None => return Err(refuse("Paths", "absolute byte path")),
        };
        let mut found = sql(aliases.query(params![id, parent, name]))?;
        require(
            sql(found.next())?.is_none(),
            "Entries",
            "overlapping live path",
        )?;
    }
    Ok(())
}
