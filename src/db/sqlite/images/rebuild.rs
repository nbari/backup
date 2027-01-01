//! Reconstruct a new working database from *checked* archival rows. No SQL
//! from the archive executes on the writable connection.

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags, params, types::ValueRef};

use super::{
    super::create_metadata_schema,
    projection::{KINDS, Table, reader_sets, tables},
};
use crate::format1::{image::ImagePair, tree::Generation};

/// Open the staged database at `path`, never through a link in its place.
///
/// `SQLite` refuses a link anywhere in the path, and the directory for
/// temporary files can lie behind one: on macOS it always does. Only that base
/// is resolved. The private directory in it was made by this command, so a
/// link in its place is refused as one in the place of the file is.
pub(crate) fn open_staged(path: &Path) -> Result<Connection> {
    let (private, name) = path
        .parent()
        .zip(path.file_name())
        .context("The staging file has no directory")?;
    let (base, directory) = private
        .parent()
        .zip(private.file_name())
        .context("The staging directory has no name")?;
    let base = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    Ok(Connection::open_with_flags(
        base.canonicalize()?.join(directory).join(name),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

/// `path` is the empty, owner-private file held by the staging guard.
pub(crate) fn rebuild(path: &Path, pair: &ImagePair, generation: Generation) -> Result<()> {
    ensure!(
        path.symlink_metadata()?.is_file() && path.metadata()?.len() == 0,
        "Recovery requires an empty staging file"
    );
    // Refuses a link before anything is written through it.
    drop(open_staged(path)?);
    let checked = pair.checked_rows();
    ensure!(
        !super::verify::missing_location(checked)?,
        "Cannot recover the catalog: a live chunk has no location or accepted loss"
    );
    create_metadata_schema(path)?;
    let mut target = open_staged(path)?;
    target.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON")?;
    let tx = target.transaction()?;
    tx.execute_batch("PRAGMA defer_foreign_keys=ON")?;
    reader_sets(checked)?;

    let indexes = drop_indexes(&tx)?;
    for (kind, alias) in KINDS.into_iter().zip(["n", "c"]) {
        for table in tables(kind) {
            if table.name != "Meta" {
                copy(checked, &tx, alias, table, generation)
                    .with_context(|| format!("Cannot rebuild {}", table.name))?;
            }
        }
        floors(checked, &tx, alias)?;
    }
    metadata(checked, &tx)?;
    // Ends precede Entries in the archive; the working insert trigger has
    // not seen these entries. Close them before creating the active index.
    // A pack without a copy on record is an orphan, as where its last copy was
    // lost. That only lets repair look for its object and prune ask for the
    // proof of its survivors.
    tx.execute_batch(
        "UPDATE Entries SET is_active=0 WHERE entry_id IN (SELECT entry_id FROM Ends);
        INSERT INTO SessionIdents SELECT ident FROM Sessions;
        UPDATE Packs SET orphaned=1 WHERE NOT EXISTS (
            SELECT 1 FROM PackCopies c WHERE c.pack_id=Packs.pack_id AND c.state!='deleted');",
    )?;
    for (_, sql) in indexes {
        tx.execute_batch(&sql)?;
    }
    attributes(checked, &tx)?;
    tx.commit()?;
    target.close().map_err(|(_, err)| err)?;
    Ok(())
}

/// The indexes that stay while the rows are copied. These tables come before
/// the one they refer to, so `SQLite` looks for waiting rows in them at every
/// row of that one: without an index it reads the whole table each time.
const KEPT_INDEXES: [&str; 6] = [
    "idx_attributecontents_content",
    "idx_contentchunks_chunk",
    "idx_contents_chunk",
    "idx_entries_attrs",
    "idx_entries_content",
    "idx_entries_link_group_history",
];

/// Drop the indexes that the copy does not need, and return how to make them.
fn drop_indexes(db: &Connection) -> Result<Vec<(String, String)>> {
    // Save only DDL from the new, locally-created schema. Indexes backing
    // inline constraints (sql IS NULL) remain in force.
    let (_, indexes): (Vec<_>, Vec<_>) = db
        .prepare(
            "SELECT name,sql FROM main.sqlite_schema WHERE type='index'
                                AND sql IS NOT NULL ORDER BY name",
        )?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .partition(|(name, _)| KEPT_INDEXES.contains(&name.as_str()));
    for (name, _) in &indexes {
        db.execute_batch(&format!("DROP INDEX \"{name}\""))?;
    }
    Ok(indexes)
}

fn copy(
    read: &Connection,
    write: &Connection,
    alias: &str,
    table: &Table,
    generation: Generation,
) -> Result<()> {
    let cols = table.columns().collect::<Vec<_>>();
    let columns = cols.join(",");
    let marks = vec!["?"; cols.len()].join(",");
    let (name, extra, values) = match table.name {
        "Publications" => ("Format1Publications", ",acknowledged", ",1".to_string()),
        "Versions" => (
            "Versions",
            ",created_gen,needs_gen",
            format!(",{0},{0}", generation.get()),
        ),
        name => (name, "", String::new()),
    };
    let mut source = read.prepare(&table.archive(alias, true))?;
    let mut rows = source.query([])?;
    let mut insert = if name == "UnreadRoots" {
        // The kind is part of the code in an image (`limits::prepare`). One
        // that vanished was not there, which is error 2 on every system.
        write.prepare(
            "INSERT INTO UnreadRoots (version_id,path,subtree,reason_code,detail,unread_kind)
             VALUES (?1,?2,?3,CASE WHEN ?4=-2 THEN 2 WHEN ?4<-2 THEN -3-?4 ELSE ?4 END,?5,
                     CASE WHEN ?4=-2 THEN 1 WHEN ?4<-2 THEN 2 ELSE 0 END)",
        )?
    } else {
        write.prepare(&format!(
            "INSERT INTO {name} ({columns}{extra}) VALUES ({marks}{values})"
        ))?
    };
    while let Some(row) = rows.next()? {
        for index in 0..cols.len() {
            insert.raw_bind_parameter(index + 1, row.get_ref(index)?)?;
        }
        insert.raw_execute()?;
    }
    Ok(())
}

fn floors(read: &Connection, write: &Connection, alias: &str) -> Result<()> {
    let mut s = read.prepare(&format!(
        "SELECT substr(name,11),value FROM {alias}.Meta WHERE name GLOB 'highwater/*'"
    ))?;
    let mut rows = s.query([])?;
    while let Some(row) = rows.next()? {
        let (name, high): (String, i64) = (row.get(0)?, row.get(1)?);
        // No UNIQUE constraint on sqlite_sequence.name. Explicit IDs set
        // some rows, while an empty table may have an allocation floor too.
        write.execute("DELETE FROM sqlite_sequence WHERE name=?", [&name])?;
        write.execute(
            "INSERT INTO sqlite_sequence VALUES(?,?)",
            params![name, high],
        )?;
    }
    Ok(())
}

fn metadata(read: &Connection, write: &Connection) -> Result<()> {
    let mut q = read.prepare(
        "SELECT name,value FROM n.Meta WHERE name IN
        ('backup_id','created_at','minimum_release','chunker') OR name GLOB 'profile/*'",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        if key == "backup_id" {
            super::super::save_backup_id_in(
                write,
                &crate::format1::sign::BackupId::parse(row.get_ref(1)?.as_blob()?)?,
            )?;
            continue;
        }
        let value = match row.get_ref(1)? {
            ValueRef::Integer(n) => n.to_string(),
            ValueRef::Blob(bytes) => STANDARD.encode(bytes),
            ValueRef::Text(text) => std::str::from_utf8(text)?.to_string(),
            _ => anyhow::bail!("Invalid checked image metadata"),
        };
        write.execute(
            "INSERT INTO Config(name,value) VALUES(?,?)",
            params![key, value],
        )?;
    }
    Ok(())
}

fn attributes(read: &Connection, write: &Connection) -> Result<()> {
    use crate::{format1::image::AttributeItems, utils::attributes::encoding};
    // Restore's working metadata has separate ACL-presence fields, whereas
    // an archive records both ACLs in one state and identifies them by type.
    // A captured ACL with no ACL item and an omitted ACL on an otherwise
    // examined entry both mean unknown. Keep any ordinary attributes.
    write.execute_batch(
        "CREATE TEMP TABLE RecoveredAcl(set_id INTEGER PRIMARY KEY,access INTEGER,def INTEGER)",
    )?;
    let mut sets = read.prepare("SELECT set_id,data FROM c.AttributeSets")?;
    let mut sets = sets.query([])?;
    while let Some(row) = sets.next()? {
        let mut access = false;
        let mut default_acl = false;
        for item in AttributeItems::new(row.get_ref(1)?.as_blob()?)? {
            match item?.kind {
                encoding::POSIX_ACCESS | encoding::NFS4_ACL | encoding::MACOS_ACL => access = true,
                encoding::POSIX_DEFAULT => default_acl = true,
                _ => {}
            }
        }
        write.execute(
            "INSERT INTO RecoveredAcl VALUES(?,?,?)",
            params![row.get::<_, i64>(0)?, access, default_acl],
        )?;
    }
    write.execute_batch("UPDATE Entries SET acl_state=3
        WHERE kind IN ('file','dir') AND (
            (acl_state=4 AND attrs_state!=4) OR
            (acl_state=1 AND NOT EXISTS (
                SELECT 1 FROM RecoveredAcl WHERE set_id=attrs_id AND (access OR def))));
        UPDATE Entries SET
        attrs_system=(SELECT CASE system WHEN 'linux' THEN 1 WHEN 'macos' THEN 2 ELSE 3 END
                      FROM Versions WHERE completed_at IS NOT NULL AND version_id>=Entries.first_version
                      ORDER BY version_id LIMIT 1),
        attrs_capture=CASE WHEN attrs_state=3 OR acl_state>=3 THEN 2 ELSE 1 END,
        attrs_missing=CASE WHEN attrs_state=3 OR acl_state>=3 THEN 2 ELSE 0 END,
        access_acl=CASE WHEN (SELECT access FROM RecoveredAcl WHERE set_id=attrs_id) THEN 2
                        WHEN acl_state>=3 THEN 3 ELSE 1 END,
        default_acl=CASE WHEN kind!='dir' THEN 0 WHEN (SELECT def FROM RecoveredAcl WHERE set_id=attrs_id) THEN 2
                         WHEN acl_state>=3 THEN 3 ELSE 1 END
        WHERE kind IN ('file','dir') AND (attrs_state!=4 OR acl_state!=4 OR attrs_id IS NOT NULL);
        DROP TABLE RecoveredAcl;")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format1::image::{ImageFile, check_writer_images};

    /// What a volume without ACLs or attributes was recorded as is no loss:
    /// a restore gives the recorded mode then, not one for the owner alone.
    #[test]
    fn a_volume_without_acls_is_told_from_an_unread_one() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "ATTACH ':memory:' AS c;
             CREATE TABLE c.AttributeSets(set_id INTEGER, data BLOB);
             CREATE TABLE Versions(version_id INTEGER, system TEXT, completed_at INTEGER);
             INSERT INTO Versions VALUES(1,'freebsd',1);
             CREATE TABLE Entries(kind TEXT, attrs_state INTEGER, acl_state INTEGER,
                 attrs_id INTEGER, first_version INTEGER DEFAULT 1, attrs_system INTEGER,
                 attrs_capture INTEGER, attrs_missing INTEGER, access_acl INTEGER,
                 default_acl INTEGER);
             INSERT INTO Entries(kind,attrs_state,acl_state) VALUES
                 ('dir',0,0),('dir',0,2),('file',2,2),('dir',0,3),('file',0,4),('file',3,2);",
        )?;
        attributes(&db, &db)?;
        let found = db
            .prepare(
                "SELECT attrs_capture,attrs_missing,access_acl,default_acl
                 FROM Entries ORDER BY rowid",
            )?
            .query_map([], |r| {
                Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)?])
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            found,
            [
                [1, 0, 1, 1],
                [1, 0, 1, 1],
                [1, 0, 1, 0],
                [2, 2, 3, 3],
                [2, 2, 3, 0],
                [2, 2, 1, 0],
            ]
        );
        Ok(())
    }

    /// Every table that is copied before the one it refers to keeps an index
    /// on the reference, or is found by its own key.
    #[test]
    fn references_copied_early_keep_their_index() -> Result<()> {
        let dir = crate::engine::testing::TempRoot::new()?;
        let path = dir.path().join("catalog");
        create_metadata_schema(&path)?;
        let db = open_staged(&path)?;
        drop_indexes(&db)?;
        let order: Vec<_> = KINDS
            .into_iter()
            .flat_map(tables)
            .map(|table| match table.name {
                "Publications" => "Format1Publications",
                name => name,
            })
            .collect();
        let mut needed = std::collections::BTreeSet::new();
        for (at, child) in order.iter().enumerate() {
            let references = db
                .prepare("SELECT \"table\", \"from\" FROM pragma_foreign_key_list(?1)")?
                .query_map([child], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (parent, column) in references {
                if order.iter().position(|name| *name == parent) <= Some(at) {
                    continue;
                }
                let key: bool = db.query_row(
                    "SELECT pk = 1 FROM pragma_table_info(?1) WHERE name = ?2",
                    [*child, &column],
                    |r| r.get(0),
                )?;
                if key {
                    continue;
                }
                let kept: Vec<String> = db
                    .prepare(
                        "SELECT l.name FROM pragma_index_list(?1) AS l
                         JOIN pragma_index_info(l.name) AS i
                         JOIN sqlite_schema AS s ON s.name = l.name
                         WHERE i.seqno = 0 AND i.name = ?2
                           AND (l.partial = 0
                                OR s.sql LIKE '% WHERE ' || ?2 || ' IS NOT NULL')",
                    )?
                    .query_map([*child, &column], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                assert!(!kept.is_empty(), "{child}.{column} refers to {parent}");
                needed.extend(kept);
            }
        }
        assert!(needed.iter().eq(KEPT_INDEXES.iter()), "{needed:?}");
        Ok(())
    }

    fn fixture(dir: &Path, name: &str) -> Result<std::path::PathBuf> {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/format1/sqlite.json"
        ))?;
        let bytes = cases
            .get("done")
            .and_then(|c| c.get(format!("sqlite.{name}")))
            .and_then(|c| c.get("out"))
            .and_then(serde_json::Value::as_str)
            .context("Missing image fixture")?;
        let path = dir.join(name);
        std::fs::write(&path, hex::decode(bytes)?)?;
        Ok(path)
    }

    fn image(path: &Path) -> Result<ImageFile<'_>> {
        Ok(ImageFile {
            path,
            digest: *blake3::hash(&std::fs::read(path)?).as_bytes(),
        })
    }

    /// Beside a default ACL that was read, an access ACL that was not is told
    /// from one that the directory does not have.
    #[test]
    fn a_lost_acl_of_a_directory_is_not_rebuilt_as_absent() -> Result<()> {
        use crate::utils::attributes::encoding::{POSIX_ACCESS, POSIX_DEFAULT, catalog};
        let dir = crate::engine::testing::TempRoot::new()?;
        let mut acl = 2_u32.to_le_bytes().to_vec();
        for (tag, perm) in [(1_u16, 7_u16), (4, 5), (32, 0)] {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(u32::MAX.to_le_bytes());
        }
        for (kind, state, expected) in [
            (POSIX_DEFAULT, 1, [1, 0, 1, 2]),
            (POSIX_DEFAULT, 3, [2, 2, 3, 2]),
            (POSIX_ACCESS, 1, [1, 0, 2, 1]),
            (POSIX_ACCESS, 3, [2, 2, 2, 3]),
        ] {
            let names = fixture(dir.path(), "names")?;
            let content = fixture(dir.path(), "content")?;
            let data = catalog::write(&[catalog::Item {
                kind,
                name: b"",
                size: acl.len() as u64,
                value: Some(&acl),
            }])?;
            let c = Connection::open(&content)?;
            c.execute(
                "INSERT INTO AttributeSets VALUES(900,?,?)",
                params![blake3::hash(&data).as_bytes(), data],
            )?;
            c.execute_batch("UPDATE Meta SET value=900 WHERE name='highwater/AttributeSets'")?;
            drop(c);
            let n = Connection::open(&names)?;
            let pinned = n.query_one("SELECT value FROM Meta WHERE name='backup_id'", [], |r| {
                r.get::<_, [u8; 32]>(0)
            })?;
            n.execute(
                "INSERT INTO Entries(entry_id,path_id,name,kind,first_version,mode,uid,gid,
                     mtime_sec,mtime_nsec,state,attrs_id,attrs_state,acl_state,flags_state)
                 SELECT 900,(SELECT min(path_id) FROM Paths),x'616363657373','dir',
                     max(version_id),488,1,1,0,0,0,900,0,?,4
                 FROM Versions WHERE completed_at IS NOT NULL",
                [state],
            )?;
            n.execute_batch("UPDATE Meta SET value=900 WHERE name='highwater/Entries'")?;
            drop(n);
            let pair = check_writer_images(image(&names)?, image(&content)?, dir.path(), pinned)
                .with_context(|| format!("ACL {kind} in state {state}"))?;
            let file = tempfile::NamedTempFile::new_in(dir.path())?;
            rebuild(file.path(), &pair, Generation::new(4)?)?;
            let found = Connection::open(file.path())?.query_one(
                "SELECT attrs_capture,attrs_missing,access_acl,default_acl
                 FROM Entries WHERE entry_id=900",
                [],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)?]),
            )?;
            assert_eq!(found, expected, "ACL {kind} in state {state}");
        }
        Ok(())
    }

    /// The base of the private directory can lie behind a link. The directory
    /// itself never is one: what a link in its place leads to stays as it is.
    #[test]
    fn a_link_in_place_of_the_scratch_directory_is_not_followed() -> Result<()> {
        let dir = crate::engine::testing::TempRoot::new()?;
        let names = fixture(dir.path(), "names")?;
        let content = fixture(dir.path(), "content")?;
        let pinned = Connection::open(&names)?.query_one(
            "SELECT value FROM Meta WHERE name='backup_id'",
            [],
            |r| r.get::<_, [u8; 32]>(0),
        )?;
        let pair = check_writer_images(image(&names)?, image(&content)?, dir.path(), pinned)?;
        let (base, behind) = (dir.path().join("base"), dir.path().join("behind"));
        for made in [&base, &base.join("scratch"), &base.join("other")] {
            std::fs::create_dir(made)?;
        }
        std::os::unix::fs::symlink(&base, &behind)?;
        std::os::unix::fs::symlink(base.join("other"), base.join("swapped"))?;
        for made in ["scratch", "other"] {
            std::fs::write(base.join(made).join("image"), b"")?;
        }

        let swapped = base.join("swapped").join("image");
        assert!(open_staged(&swapped).is_err());
        assert!(rebuild(&swapped, &pair, Generation::new(4)?).is_err());
        assert_eq!(std::fs::read(base.join("other").join("image"))?, b"");

        let plain = behind.join("scratch").join("image");
        rebuild(&plain, &pair, Generation::new(4)?)?;
        open_staged(&plain)?;
        Ok(())
    }

    #[test]
    fn rebuild_keeps_coverage_not_expired_history_and_restores_numbers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let names = fixture(dir.path(), "names")?;
        let content = fixture(dir.path(), "content")?;
        let n = Connection::open(&names)?;
        let pinned = n.query_one("SELECT value FROM Meta WHERE name='backup_id'", [], |r| {
            r.get::<_, [u8; 32]>(0)
        })?;
        // Only version 3 is kept. The closed entry, extra path, form-2
        // content, its map and the second chunk are expired, but both
        // encoding lengths still prove the end of the surviving pack.
        n.execute_batch(
            "INSERT INTO Paths VALUES(2,x'2f6f6c64');
            UPDATE Entries SET path_id=2,first_version=1 WHERE entry_id=3;
            INSERT INTO Ends VALUES (1,3);
            UPDATE Meta SET value=500 WHERE name='highwater/Paths';",
        )?;
        drop(n);
        Connection::open(&content)?.execute(
            "UPDATE Meta SET value=99 WHERE name='highwater/Sources'",
            [],
        )?;
        let pair = check_writer_images(image(&names)?, image(&content)?, dir.path(), pinned)?;
        let file = tempfile::NamedTempFile::new_in(dir.path())?;
        rebuild(file.path(), &pair, Generation::new(4)?)?;
        let db = Connection::open(file.path())?;
        for (name, want) in [
            ("Versions", 1),
            ("Entries", 2),
            ("Ends", 0),
            ("Paths", 1),
            ("Contents", 2),
            ("ContentChunks", 0),
            ("Chunks", 1),
            ("Encodings", 2),
            ("PackEntries", 2),
            ("Packs", 1),
            ("SessionIdents", 1),
        ] {
            assert_eq!(
                db.query_one(&format!("SELECT count(*) FROM {name}"), [], |r| r
                    .get::<_, i64>(0))?,
                want,
                "{name}"
            );
        }
        assert_eq!(
            db.query_one(
                "INSERT INTO Paths(path) VALUES(x'2f6e6577') RETURNING path_id",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            501
        );
        assert_eq!(
            db.query_one(
                "SELECT seq FROM sqlite_sequence WHERE name='Sources'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            99
        );
        assert_eq!(
            db.query_one(
                "SELECT count(*) FROM sqlite_schema WHERE name='idx_entries_one_active'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }
}
