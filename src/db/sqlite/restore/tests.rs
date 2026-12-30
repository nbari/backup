use super::*;
use crate::{
    db::sqlite::{RestoreEntry, ScannedEntry, ViewEntry, assert_indexed_queries, restore_entries},
    engine::view::parse_target,
    utils::{format::escaped_path, stat::Special},
};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

#[test]
fn restore_scope_seeks_both_indexes_without_scans_or_sorts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
    let conn = catalog.pool.get()?;
    tree(&conn)?;
    conn.execute_batch(
        "INSERT INTO Contents (content_id, form, hash, size, chunks, profile)
         SELECT entry_id + 1, 2, CAST(printf('%032d', entry_id) AS BLOB), 2, 2, 1
         FROM Entries WHERE kind = 'file' AND link_group IS NULL;
         UPDATE Entries SET content_id = entry_id + 1, size = 2
         WHERE kind = 'file' AND link_group IS NULL;
         ANALYZE",
    )?;
    assert_indexed_queries(&conn, [("restore file ID", ID_PATH)])?;
    let id_plan = query_plan(&conn, ID_PATH)?;
    assert!(id_plan.iter().any(|detail| {
        detail.starts_with("SEARCH Entries") && detail.contains("INTEGER PRIMARY KEY")
    }));
    for scope in [
        Scope::Exact(b"/a", b"b"),
        Scope::Children(b"/a"),
        Scope::Below(b"/a/", b"/a0"),
    ] {
        for rows in [
            Rows::Any,
            Rows::NonDirectory,
            Rows::Files,
            Rows::Others,
            Rows::Directories,
            Rows::Specials,
        ] {
            let sql = scope.sql(rows);
            assert_indexed_queries(&conn, [("scoped restore", sql.as_str())])?;
            let mut paths = false;
            let mut entries = false;
            for detail in query_plan(&conn, &sql)? {
                paths |= detail.starts_with("SEARCH Paths")
                    && detail.contains("sqlite_autoindex_Paths_1");
                entries |= detail.starts_with("SEARCH Entries")
                    && detail.contains("sqlite_autoindex_Entries_1")
                    // One name is looked up by it, not among all of its directory.
                    && (!matches!(scope, Scope::Exact(..))
                        || detail.contains("(path_id=? AND name=?"));
            }
            assert!(paths && entries, "{sql}");
        }
    }
    Ok(())
}

fn query_plan(conn: &Connection, sql: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    let mut rows = stmt.raw_query();
    let mut details = Vec::new();
    while let Some(row) = rows.next()? {
        let detail: String = row.get(3)?;
        assert!(!detail.starts_with("SCAN "), "{detail}: {sql}");
        details.push(detail);
    }
    Ok(details)
}

fn tree(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
            VALUES (1, 1, 2, 2, 1, 1, 'linux'), (2, 3, 4, 4, 2, 2, 'linux');
         INSERT INTO LinkGroups (link_group, first_version) VALUES (1, 1);
         INSERT INTO Contents (content_id, form, size, chunks, profile)
            VALUES (1, 0, 0, 0, 1);",
    )?;
    for (parent, name, kind) in [
        (b"/".as_slice(), b"".as_slice(), "dir"),
        (b"/", b"a", "dir"),
        (b"/", b"ab", "dir"),
        (b"/", b"a-", "dir"),
        (b"/a", b"file", "file"),
        (b"/a", b"hard", "file"),
        (b"/a", b"byte-\xff", "file"),
        (b"/a", b"byte-\\xFF", "file"),
        (b"/a", b"only-\xfe", "file"),
        (b"/a", b"raw-\\z", "file"),
        (b"/a", b"same", "file"),
        (b"/a/same", b"", "dir"),
        (b"/a/same", b"carried", "file"),
        (b"/a", b"alias", "symlink"),
        (b"/a/alias", b"carried", "file"),
        (b"/a", b"pipe", "fifo"),
        (b"/a", b"socket", "socket"),
        (b"/a", b"retargeted", "dir"),
        (b"/a/into-parent", b"", "dir"),
        (b"/a/implicit/deep", b"child", "file"),
        (b"/a/empty", b"", "dir"),
        (b"/ab", b"file", "file"),
        (b"/a-", b"file", "file"),
        // At the ends of the byte range below `/a`.
        (b"/a/\xff\xff", b"child", "file"),
        (b"/a/\x01", b"child", "file"),
        (b"/", b"a0", "dir"),
        (b"/a0", b"file", "file"),
        (b"/a0/deep", b"file", "file"),
    ] {
        entry(conn, parent, name, kind)?;
    }
    for i in 0..32 {
        let name = format!("branch-{i:02}");
        entry(conn, b"/a", name.as_bytes(), "dir")?;
        let branch = format!("/a/{name}");
        for j in 0..8 {
            entry(
                conn,
                branch.as_bytes(),
                format!("leaf-{j}").as_bytes(),
                "file",
            )?;
        }
    }
    entry(conn, b"/a/retargeted", b"", "dir")?;
    entry(conn, b"/a", b"into-parent", "dir")?;
    entry(conn, b"/a/retargeted", b"child", "file")?;
    entry(conn, b"/a/into-parent", b"child", "file")?;
    conn.execute_batch(
        "UPDATE Entries SET link_group = 1 WHERE name IN (x'66696c65', x'68617264')
            AND path_id = (SELECT path_id FROM Paths WHERE path = x'2f61');
         INSERT INTO Ends (entry_id, last_version) SELECT entry_id, 1 FROM Entries WHERE name = x'73616d65';
         UPDATE Entries SET first_version = 2 WHERE name = x'70697065';
         INSERT INTO Ends (entry_id, last_version) SELECT entry_id, 1 FROM Entries
         WHERE name = CAST('retargeted' AS BLOB)
            OR (name = x'' AND path_id = (
                SELECT path_id FROM Paths WHERE path = CAST('/a/into-parent' AS BLOB)
            ));
         UPDATE Entries SET first_version = 2, mode = 449 WHERE name = x''
            AND path_id = (SELECT path_id FROM Paths WHERE path = CAST('/a/retargeted' AS BLOB));
         UPDATE Entries SET first_version = 2, mode = 450 WHERE name = CAST('into-parent' AS BLOB);",
    )?;
    Ok(())
}

fn entry(conn: &Connection, parent: &[u8], name: &[u8], kind: &str) -> Result<()> {
    conn.execute("INSERT OR IGNORE INTO Paths (path) VALUES (?1)", [parent])?;
    conn.execute(
        "INSERT INTO Entries (path_id, name, kind, content_id, target,
                              first_version, mode, uid, gid, mtime_sec, mtime_nsec, state, size)
         VALUES ((SELECT path_id FROM Paths WHERE path = ?1), ?2, ?3, ?4, ?5, 1,
                 448, 1000, 1000, 12, 34, 0, (SELECT size FROM Contents WHERE content_id = ?4))",
        params![
            parent,
            name,
            kind,
            (kind == "file").then_some(1),
            (kind == "symlink").then_some(b"not-followed".as_slice())
        ],
    )?;
    Ok(())
}

type Entries = (Vec<RestoreEntry>, Vec<ScannedEntry>, Vec<ScannedEntry>);

/// The former restore filter, over the full version rather than indexed keys.
fn former_selection(
    conn: &Connection,
    version: i64,
    target: &ViewTarget,
    reading: Reading,
    listed: &[ViewEntry],
) -> Result<Entries> {
    let mut files = restore_entries(conn, version)?;
    let mut others = other_entries(conn, version)?;
    let wanted = match target {
        ViewTarget::Id(id) => listed
            .iter()
            .find(|row| row.id == *id)
            .map(|row| row.path.clone())
            .ok_or_else(|| {
                anyhow!("Backup \"t\" has no file with id {id} in version {version}.")
            })?,
        ViewTarget::Path(path) => path_named(path, reading, |path| {
            Ok(files
                .iter()
                .map(|file| &file.path)
                .chain(others.iter().map(|other| &other.path))
                .any(|at| at == path || at.starts_with(path)))
        })?,
    };
    let not_a_directory = |other: &ScannedEntry| other.special != Special::Directory;
    let above = others
        .iter()
        .filter(|other| {
            !not_a_directory(other) && other.path != wanted && wanted.starts_with(&other.path)
        })
        .cloned()
        .collect();
    if files.iter().any(|file| file.path == wanted)
        || others
            .iter()
            .any(|other| other.path == wanted && not_a_directory(other))
    {
        files.retain(|file| file.path == wanted);
        others.retain(|other| other.path == wanted && not_a_directory(other));
    } else {
        files.retain(|file| file.path.starts_with(&wanted));
        others.retain(|other| other.path.starts_with(&wanted));
    }
    if files.is_empty() && others.is_empty() {
        return Err(anyhow!(
            "Backup \"t\" has nothing at {} in version {version}.",
            escaped_path(&wanted)
        ));
    }
    Ok((files, others, above))
}

#[test]
fn indexed_restore_matches_former_selection_over_generated_tree() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
    let conn = catalog.pool.get()?;
    tree(&conn)?;
    for version in [1, 2] {
        let mut targets: Vec<_> = [
            b"/".as_slice(),
            b"/a",
            b"/ab",
            b"/a-",
            b"/a0",
            b"/a/\xff\xff",
            b"/a/\x01",
            b"//a/./",
            b"/a//same",
            b"/a/file/",
            b"/a/alias",
            b"/a/retargeted",
            b"/a/into-parent",
            b"/a/pipe",
            b"/a/socket",
            b"/a/implicit",
            b"/a/empty",
            b"/a/absent",
            b"/a/../ab",
            b"/a/byte-\xff",
            b"/a/byte-\\xFF",
            b"/a/only-\\xFE",
            b"/a/raw-\\z",
            b"/a/missing-\\z",
            b"#99999",
        ]
        .into_iter()
        .map(|bytes| OsStr::from_bytes(bytes).to_os_string())
        .collect();
        let listed = catalog.view_entries(version, None)?;
        for row in &listed {
            targets.push(row.id.to_string().into());
            targets.push(row.path.as_os_str().to_os_string());
        }
        for i in 0..32 {
            targets.push(format!("/a/branch-{i:02}").into());
        }
        for raw in targets {
            let target = parse_target(&raw)?;
            for reading in [Reading::AsListed, Reading::Literal] {
                let expected = former_selection(&conn, version, &target, reading, &listed)
                    .map_err(|e| e.to_string());
                let got = catalog
                    .restore_snapshot("t", Some(version), Some((&target, reading)))
                    .and_then(|selected| selected.ok_or_else(|| anyhow!("version disappeared")))
                    .map(|selected| (selected.files, selected.others, selected.above))
                    .map_err(|e| e.to_string());
                assert_eq!(got, expected, "{raw:?}, {reading:?}, version {version}");
            }
        }
    }
    Ok(())
}
