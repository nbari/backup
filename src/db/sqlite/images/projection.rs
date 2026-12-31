//! The format 1 projection of a single working catalog snapshot.

use anyhow::{Result, ensure};
use rusqlite::{Connection, params};

use super::{FormatRows, Metadata, mark::Floors};
use crate::format1::image::{ImageKind, liveness};

pub(super) struct Table {
    pub name: &'static str,
    columns: &'static str,
    key: &'static str,
    from: &'static str,
    // A large table has an independently derived set of required rows.
    keep: Option<(&'static str, &'static str)>,
    own_id: bool,
}

macro_rules! table {
    ($name:ident, $key:literal, $columns:literal, $from:literal $(, $work:literal, $read:literal)? $(; $id:ident)?) => {
        Table {
            name: stringify!($name), columns: $columns, key: $key, from: $from,
            keep: table!(@keep $($work, $read)?),
            own_id: table!(@id $($id)?),
        }
    };
    (@keep) => { None };
    (@keep $work:literal, $read:literal) => { Some(($work, $read)) };
    (@id) => { false };
    (@id id) => { true };
}

const NAMES: &[Table] = &[
    table!(Meta, "name", "name,value", "FROM temp.NamesMeta"),
    table!(Versions, "version_id",
        "version_id,started_at,scanned_at,completed_at,as_of,label,pinned,system,files_read,files_carried,files_unread,files_torn,meta_omitted",
        "SELECT version_id,started_at,scanned_at,completed_at,as_of,label,pinned,system,files_read,files_carried,
         CASE WHEN version_id IN (SELECT version_id FROM temp.LimitVersions)
              THEN (SELECT count(*) FROM temp.ArchiveUnread WHERE version_id=v.version_id)
              ELSE files_unread END,files_torn,meta_omitted FROM main.Versions v"; id),
    table!(Paths, "path_id", "path_id,path", "FROM main.Paths WHERE length(path)<=65536",
        "path_id IN (SELECT path_id FROM temp.KeepPaths)", "path_id IN (SELECT path_id FROM KeepPaths)"; id),
    table!(Names, "name_id", "name_id,kind,name", "FROM main.Names"; id),
    table!(
        Ends,
        "last_version,entry_id",
        "last_version,entry_id",
        "FROM main.Ends WHERE entry_id NOT IN (SELECT entry_id FROM temp.OmittedEntries)",
        "entry_id IN (SELECT entry_id FROM temp.KeepEntries)",
        "entry_id IN (SELECT entry_id FROM LiveEntries)"
    ),
    table!(Entries, "entry_id",
        "entry_id,path_id,name,kind,content_id,size,target,rdev_major,rdev_minor,first_version,mode,uid,gid,user_name_id,group_name_id,mtime_sec,mtime_nsec,btime_sec,btime_nsec,flags,state,link_group,attrs_id,attrs_state,acl_state,flags_state",
        "FROM main.Entries WHERE entry_id NOT IN (SELECT entry_id FROM temp.OmittedEntries)",
        "entry_id IN (SELECT entry_id FROM temp.KeepEntries)", "entry_id IN (SELECT entry_id FROM LiveEntries)"; id),
    table!(
        UnreadRoots,
        "version_id,path",
        "version_id,path,subtree,reason_code,detail",
        "FROM temp.ArchiveUnread"
    ),
    table!(LinkGroups, "link_group", "link_group,first_version", "FROM main.LinkGroups"; id),
    table!(
        MountPoints,
        "version_id,path",
        "version_id,path,dev,ino,volume_id",
        "FROM main.MountPoints WHERE length(path)<=65536"
    ),
    table!(
        Publications,
        "gen",
        "gen,image_commitment,parent,latest_version,published_at,term,epoch",
        "FROM temp.ImagePublications"
    ),
];

const CONTENT: &[Table] = &[
    table!(Meta, "name", "name,value", "FROM temp.ContentMeta"),
    table!(AttributeSets, "set_id", "set_id,hash,data",
        "FROM main.AttributeSets WHERE set_id NOT IN (SELECT set_id FROM temp.UnboundSets)"; id),
    table!(
        AttributeContents,
        "set_id,item",
        "set_id,item,content_id",
        "FROM main.AttributeContents WHERE set_id NOT IN (SELECT set_id FROM temp.UnboundSets)"
    ),
    table!(Sources, "source_id", "source_id,kind,path,explicit,profile,added_at",
        "FROM main.Sources WHERE length(path)<=65536"; id),
    table!(
        Excludes,
        "pattern",
        "pattern,added_at",
        "FROM main.Excludes"
    ),
    table!(Recipients, "recipient_id", "recipient_id,suite,public_key,role,name,added_at,state,slot",
        "FROM temp.ImageRecipients"; id),
    table!(Sessions, "session_id", "session_id,ident,created_at,term,epoch",
        "FROM temp.ImageSessions
         WHERE session_id IN (SELECT session_id FROM temp.KeepKeys)"; id),
    table!(
        SessionWraps,
        "session_id,recipient_id",
        "session_id,recipient_id,enc,wrapped",
        "FROM temp.ImageSessionWraps
         WHERE session_id IN (SELECT session_id FROM temp.KeepKeys)"
    ),
    table!(Keys, "key_id", "key_id,ident,session_id",
        "SELECT k.key_id,k.ident,s.session_id FROM main.Keys k
         JOIN temp.KeepKeys s USING(key_id)"; id),
    table!(Contents, "content_id", "content_id,form,hash,chunk_id,size,chunks,profile",
        "FROM main.Contents",
        "content_id IN (SELECT content_id FROM temp.KeepContents)", "content_id IN (SELECT content_id FROM LiveContents)"; id),
    table!(
        ContentChunks,
        "content_id,seq",
        "content_id,seq,chunk_id,offset",
        "FROM main.ContentChunks",
        "content_id IN (SELECT content_id FROM temp.KeepContents)",
        "content_id IN (SELECT content_id FROM LiveContents)"
    ),
    table!(Chunks, "chunk_id", "chunk_id,hash,size", "FROM main.Chunks",
        "chunk_id IN (SELECT chunk_id FROM temp.KeepChunks)", "chunk_id IN (SELECT chunk_id FROM LiveChunks)"; id),
    table!(
        LostChunks,
        "chunk_id",
        "chunk_id,accepted_at",
        "FROM main.LostChunks WHERE chunk_id IN (SELECT chunk_id FROM temp.KeepChunks)"
    ),
    table!(Encodings, "enc_id", "enc_id,chunk_id,key_id,seq,codec,enc_len,enc_hash",
        "FROM main.Encodings",
        "enc_id IN (SELECT enc_id FROM temp.KeepEncodings)", "enc_id IN (SELECT enc_id FROM KeepEncodings)"; id),
    table!(Packs, "pack_id", "pack_id,hash,len,body_len", "FROM main.Packs"; id),
    table!(
        PackEntries,
        "pack_id,offset",
        "pack_id,offset,enc_id",
        "FROM main.PackEntries",
        "pack_id IN (SELECT pack_id FROM main.Packs)",
        "pack_id IN (SELECT pack_id FROM c.Packs)"
    ),
    table!(Destinations, "dest_id", "dest_id,kind,target,ident,created_at,floor_gen,floor_head,s3_retention_mode,s3_retention_days,host_can_delete,term_seen,size_limit",
        "FROM main.Destinations"; id),
    table!(
        PackCopies,
        "pack_id,dest_id",
        "pack_id,dest_id,state,recorded_gen,retired_gen",
        "FROM main.PackCopies"
    ),
    table!(
        PackReads,
        "dest_id,pack_id",
        "dest_id,pack_id,read_at",
        "FROM main.PackReads"
    ),
    table!(
        HeldVersions,
        "version_id,dest_id",
        "version_id,dest_id,held_at,seal_gen",
        "FROM main.HeldVersions"
    ),
    table!(
        CatalogObjects,
        "dest_id,kind,hash,first_gen",
        "dest_id,kind,hash,len,first_gen,last_gen",
        "FROM main.CatalogObjects"
    ),
];

pub(super) const KINDS: [ImageKind; 2] = [ImageKind::Names, ImageKind::Content];

pub(super) const fn tables(kind: ImageKind) -> &'static [Table] {
    match kind {
        ImageKind::Names => NAMES,
        ImageKind::Content => CONTENT,
    }
}

impl Table {
    fn view(&self) -> String {
        format!("temp.Archive{}", self.name)
    }

    pub fn expired_keys(&self, alias: &str) -> String {
        let (_, read) = self.keep.unwrap_or(("", "false"));
        let key = if self.key.contains(',') {
            self.key.to_owned()
        } else {
            format!("{},0", self.key)
        };
        format!("SELECT {key} FROM {alias}.{} WHERE NOT ({read})", self.name)
    }

    pub const fn is_large(&self) -> bool {
        self.keep.is_some()
    }

    pub fn columns(&self) -> impl Iterator<Item = &str> + Clone {
        self.columns.split(',')
    }

    pub fn archive(&self, alias: &str, required: bool) -> String {
        let filter = required
            .then_some(self.keep)
            .flatten()
            .map_or("", |(_, read)| read);
        self.select(&format!("{alias}.{}", self.name), filter)
    }

    pub fn working(&self, kind: ImageKind) -> String {
        let filter = self.keep.map_or("", |(work, _)| work);
        self.select(&self.source(kind), filter)
    }

    fn source(&self, kind: ImageKind) -> String {
        if self.name == "Meta" {
            return format!("temp.{}", meta(kind));
        }
        self.view()
    }

    fn select(&self, source: &str, filter: &str) -> String {
        let filter = if filter.is_empty() {
            String::new()
        } else {
            format!(" WHERE {filter}")
        };
        format!(
            "SELECT {} FROM {source}{filter} ORDER BY {}",
            self.columns, self.key
        )
    }

    pub fn write(&self, db: &Connection, kind: ImageKind, append: bool) -> Result<()> {
        let target = format!("image.{}", self.name);
        let source = self.source(kind);
        let keys = self.key.split(',');
        let join = keys
            .clone()
            .map(|k| format!("s.{k}=d.{k}"))
            .collect::<Vec<_>>()
            .join(" AND ");
        let data = self.columns().filter(|c| !keys.clone().any(|k| k == *c));
        let differences = data
            .clone()
            .map(|c| format!("s.{c} IS NOT d.{c}"))
            .collect::<Vec<_>>()
            .join(" OR ");

        if !append {
            db.execute(
                &format!(
                    "INSERT INTO {target} ({}) {}",
                    self.columns,
                    self.working(kind)
                ),
                [],
            )?;
        } else if let Some((keep, _)) = self.keep {
            if !differences.is_empty() {
                let changed: bool = db.query_one(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM {source} s CROSS JOIN {target} d ON {join}
                     WHERE {differences})"
                    ),
                    [],
                    |r| r.get(0),
                )?;
                ensure!(!changed, "An immutable image row changed.");
            }
            db.execute(
                &format!(
                    "INSERT INTO {target} ({}) SELECT {} FROM {source} s
                 WHERE {keep} AND NOT EXISTS (SELECT 1 FROM {target} d WHERE {join}) ORDER BY {}",
                    self.columns, self.columns, self.key
                ),
                [],
            )?;
        } else {
            db.execute(&format!(
                "DELETE FROM {target} AS d WHERE NOT EXISTS (SELECT 1 FROM {source} s WHERE {join})"), [])?;
            let changes = data
                .clone()
                .map(|c| format!("{c}=excluded.{c}"))
                .collect::<Vec<_>>()
                .join(",");
            let update = if changes.is_empty() {
                "DO NOTHING".to_owned()
            } else {
                let differences = data
                    .map(|c| format!("excluded.{c} IS NOT {}.{c}", self.name))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                format!("DO UPDATE SET {changes} WHERE {differences}")
            };
            db.execute(
                &format!(
                    "INSERT INTO {target} ({}) SELECT {} FROM {source} WHERE true ORDER BY {}
                 ON CONFLICT ({}) {update}",
                    self.columns, self.columns, self.key, self.key
                ),
                [],
            )?;
        }
        Ok(())
    }
}

pub(super) const fn meta(kind: ImageKind) -> &'static str {
    match kind {
        ImageKind::Names => "NamesMeta",
        ImageKind::Content => "ContentMeta",
    }
}

pub(super) fn prepare(
    db: &Connection,
    input: &Metadata<'_>,
    rows: &impl FormatRows,
) -> Result<Floors> {
    db.execute_batch(
        "CREATE TEMP TABLE NamesMeta(name TEXT PRIMARY KEY,value ANY) STRICT, WITHOUT ROWID;
         CREATE TEMP TABLE ContentMeta(name TEXT PRIMARY KEY,value ANY) STRICT, WITHOUT ROWID;",
    )?;
    rows.stage(db)?;
    super::limits::prepare(db)?;
    for kind in KINDS {
        for table in tables(kind).iter().filter(|t| t.name != "Meta") {
            let query = if table.from.starts_with("FROM ") {
                format!("SELECT {} {}", table.columns, table.from)
            } else {
                table.from.to_owned()
            };
            db.execute_batch(&format!(
                "CREATE TEMP VIEW {} ({}) AS {query}",
                table.view().trim_start_matches("temp."),
                table.columns,
            ))?;
        }
    }
    keep(db)?;
    let mut floors = Floors::default();
    for kind in KINDS {
        let meta = meta(kind);
        db.execute(
            &format!(
            "INSERT INTO temp.{meta} VALUES ('format',1),('chunker','fastcdc'),('backup_id',?1),
             ('created_at',?2),('minimum_release',?3)"),
            params![input.backup_id, input.created_at, input.minimum_release],
        )?;
        for &(id, profile) in input.profiles {
            db.execute(
                &format!("INSERT INTO temp.{meta} VALUES (?,?)"),
                params![format!("profile/{id}"), profile],
            )?;
        }
        for table in tables(kind).iter().filter(|t| t.own_id) {
            let seq = match table.name {
                "Sessions" | "Recipients" => rows.floor(table.name)?,
                _ => db.query_one(
                    "SELECT coalesce(max(seq),0) FROM main.sqlite_sequence WHERE name=?",
                    [table.name],
                    |r| r.get(0),
                )?,
            };
            floors.push(seq);
            db.execute(
                &format!("INSERT INTO temp.{meta} VALUES (?,?)"),
                params![format!("highwater/{}", table.name), seq],
            )?;
        }
    }
    Ok(floors)
}

// Start from the working catalog's indexed intervals, removing only entries
// outside the format's limits. The reader derives reachability independently.
fn keep(db: &Connection) -> Result<()> {
    let contents = super::super::contents::reached_contents!(
        "SELECT e.content_id,e.attrs_id FROM temp.KeepEntries l
         CROSS JOIN main.Entries e USING(entry_id)"
    );
    db.execute_batch(&format!(
        "CREATE TEMP TABLE KeepEntries(entry_id INTEGER PRIMARY KEY);
         INSERT INTO KeepEntries SELECT entry_id FROM main.LiveEntries
         WHERE entry_id NOT IN (SELECT entry_id FROM temp.OmittedEntries);
         CREATE TEMP TABLE KeepPaths(path_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepPaths SELECT e.path_id FROM KeepEntries l
           CROSS JOIN main.Entries e USING(entry_id);
         CREATE TEMP TABLE KeepContents(content_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepContents {contents};
         -- Some captures belong to unfinished versions or an omitted path.
         -- An indirect binding needs its live content identity in the image.
         CREATE TEMP TABLE UnboundSets(set_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO UnboundSets
           SELECT set_id FROM main.AttributeContents
           WHERE content_id NOT IN (SELECT content_id FROM temp.KeepContents);
         CREATE TEMP TABLE KeepChunks(chunk_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepChunks SELECT m.chunk_id FROM KeepContents l
           CROSS JOIN main.ContentMap m USING(content_id);
         CREATE TEMP TABLE KeepEncodings(enc_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepEncodings SELECT enc_id FROM main.PackEntries;
         CREATE TEMP TABLE KeepKeys(key_id INTEGER PRIMARY KEY, session_id INTEGER NOT NULL);
         INSERT INTO KeepKeys
         SELECT DISTINCT e.key_id,s.session_id FROM KeepChunks l
         CROSS JOIN main.Encodings e USING(chunk_id)
         CROSS JOIN main.PackEntries p USING(enc_id)
         LEFT JOIN temp.ImageKeySessions s USING(key_id);
         CREATE INDEX temp.keep_keys_session ON KeepKeys(session_id);"
    ))?;
    Ok(())
}

pub(super) fn reader_sets(db: &Connection) -> Result<()> {
    db.execute_batch(&format!(
        "CREATE TABLE KeepPaths(path_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepPaths {};
         CREATE TABLE KeepEncodings(enc_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO KeepEncodings SELECT enc_id FROM ({});
         ",
        liveness::PATHS,
        liveness::PRESENT_PACK_ENTRIES,
    ))?;
    Ok(())
}
