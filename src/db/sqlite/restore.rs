//! The version and the scope of a restore, read in one catalog snapshot.

use super::{
    OTHER_COLUMNS, RESTORE_COLUMNS, RestoreSnapshot, SqliteCatalog, completed_version_in,
    joined_path, other_entries, other_entry, path_bytes, restore_entries, restore_entry,
    subtree_bounds,
};
use crate::{
    engine::view::{Reading, ViewTarget, path_named},
    utils::format::escaped_path,
};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

impl SqliteCatalog {
    pub(crate) fn restore_snapshot(
        &self,
        name: &str,
        requested: Option<i64>,
        target: Option<(&ViewTarget, Reading)>,
    ) -> Result<Option<RestoreSnapshot>> {
        let conn = self.pool.get()?;
        let tx = conn.unchecked_transaction()?;
        let version = match requested {
            Some(id) => Some(completed_version_in(&tx, name, id)?),
            None => tx.query_row(
                "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?,
        };
        let selected = version
            .map(|version| match target {
                None => Ok(RestoreSnapshot {
                    version,
                    files: restore_entries(&tx, version)?,
                    others: other_entries(&tx, version)?,
                    above: Vec::new(),
                }),
                Some((target, reading)) => scoped(&tx, name, version, target, reading),
            })
            .transpose()?;
        tx.commit()?;
        Ok(selected)
    }
}

/// Two keys can name the same path: a source root and a child of its parent.
fn exact(path: &Path) -> impl Iterator<Item = Scope<'_>> {
    let child = path.parent().zip(path.file_name()).map(|(parent, name)| {
        use std::os::unix::ffi::OsStrExt as _;
        Scope::Exact(path_bytes(parent), name.as_bytes())
    });
    std::iter::once(Scope::Exact(path_bytes(path), b"")).chain(child)
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Exact(&'a [u8], &'a [u8]),
    Children(&'a [u8]),
    Below(&'a [u8], &'a [u8]),
}

#[derive(Clone, Copy)]
enum Rows {
    Any,
    NonDirectory,
    Files,
    Others,
    Directories,
    Specials,
}

impl Scope<'_> {
    fn sql(self, rows: Rows) -> String {
        let scope = match self {
            Self::Exact(..) => "Paths.path = ?2 AND Entries.name = ?3",
            Self::Children(_) => "Paths.path = ?2 AND Entries.name > x''",
            Self::Below(..) => "Paths.path > ?2 AND Paths.path < ?3",
        };
        let (columns, join, kind) = match rows {
            Rows::Any => ("1", "", ""),
            Rows::NonDirectory => ("1", "", "AND Entries.kind <> 'dir'"),
            Rows::Files => (
                RESTORE_COLUMNS,
                "CROSS JOIN Contents ON Contents.content_id = Entries.content_id",
                "AND Entries.kind = 'file'",
            ),
            Rows::Others => (OTHER_COLUMNS, "", "AND Entries.kind <> 'file'"),
            Rows::Directories => (OTHER_COLUMNS, "", "AND Entries.kind = 'dir'"),
            Rows::Specials => (OTHER_COLUMNS, "", "AND Entries.kind NOT IN ('file', 'dir')"),
        };
        // Drive the lookups from the byte path index, even for a catalog
        // whose statistics would favor scanning entries by version.
        format!(
            "SELECT {columns} FROM Paths
             CROSS JOIN Entries INDEXED BY idx_entries_path_history ON Entries.path_id = Paths.path_id
             {join}
             WHERE {scope} {kind}
               AND NOT EXISTS (SELECT 1 FROM Versions WHERE version_id = ?1 AND pruned = 1)
               AND Entries.first_version <= ?1
               AND (Entries.last_version IS NULL OR Entries.last_version >= ?1)"
        )
    }

    fn read<T>(
        self,
        conn: &Connection,
        version: i64,
        rows: Rows,
        take: impl FnOnce(&mut rusqlite::Rows<'_>) -> rusqlite::Result<T>,
    ) -> Result<T> {
        let mut stmt = conn.prepare_cached(&self.sql(rows))?;
        let mut found = match self {
            Self::Exact(path, name) | Self::Below(path, name) => {
                stmt.query(params![version, path, name])?
            }
            Self::Children(path) => stmt.query(params![version, path])?,
        };
        Ok(take(&mut found)?)
    }

    fn exists(self, conn: &Connection, version: i64, rows: Rows) -> Result<bool> {
        self.read(conn, version, rows, |found| Ok(found.next()?.is_some()))
    }

    fn collect<T>(
        self,
        conn: &Connection,
        version: i64,
        rows: Rows,
        into: &mut Vec<T>,
        decode: fn(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<()> {
        self.read(conn, version, rows, |found| {
            while let Some(row) = found.next()? {
                into.push(decode(row)?);
            }
            Ok(())
        })
    }
}

const ID_PATH: &str = "SELECT Paths.path, Entries.name FROM Entries
             JOIN Paths ON Paths.path_id = Entries.path_id
             WHERE Entries.entry_id = ?1 AND Entries.kind = 'file'
               AND Entries.first_version <= ?2
               AND (Entries.last_version IS NULL OR Entries.last_version >= ?2)";

fn id_path(conn: &Connection, version: i64, id: i64) -> Result<Option<PathBuf>> {
    Ok(conn
        .query_row(ID_PATH, params![id, version], |row| {
            Ok(joined_path(row.get(0)?, row.get(1)?))
        })
        .optional()?)
}

fn has_path(conn: &Connection, version: i64, typed: &Path) -> Result<bool> {
    let path: PathBuf = typed.components().collect();
    let (directory, first, end) = subtree_bounds(&path);
    for scope in exact(&path).chain([Scope::Children(&directory), Scope::Below(&first, &end)]) {
        if scope.exists(conn, version, Rows::Any)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn scoped(
    conn: &Connection,
    name: &str,
    version: i64,
    target: &ViewTarget,
    reading: Reading,
) -> Result<RestoreSnapshot> {
    let wanted = match target {
        ViewTarget::Id(id) => id_path(conn, version, *id)?.ok_or_else(|| {
            anyhow!("Backup \"{name}\" has no file with id {id} in version {version}.")
        })?,
        ViewTarget::Path(typed) => {
            path_named(typed, reading, |path| has_path(conn, version, path))?
        }
    };
    // The lookup uses components, but errors use the spelling from path_named.
    let path: PathBuf = wanted.components().collect();
    let mut shadowed = false;
    for scope in exact(&path) {
        if scope.exists(conn, version, Rows::NonDirectory)? {
            shadowed = true;
            break;
        }
    }

    let mut files = Vec::new();
    let mut others = Vec::new();
    if shadowed {
        for scope in exact(&path) {
            scope.collect(conn, version, Rows::Files, &mut files, restore_entry)?;
            scope.collect(conn, version, Rows::Specials, &mut others, other_entry)?;
        }
    } else {
        for scope in exact(&path) {
            scope.collect(conn, version, Rows::Directories, &mut others, other_entry)?;
        }
        let (directory, first, end) = subtree_bounds(&path);
        for scope in [Scope::Children(&directory), Scope::Below(&first, &end)] {
            scope.collect(conn, version, Rows::Files, &mut files, restore_entry)?;
            scope.collect(conn, version, Rows::Others, &mut others, other_entry)?;
        }
    }
    if files.is_empty() && others.is_empty() {
        return Err(anyhow!(
            "Backup \"{name}\" has nothing at {} in version {version}.",
            escaped_path(&wanted)
        ));
    }
    let mut above = Vec::new();
    for ancestor in path.ancestors().skip(1) {
        for scope in exact(ancestor) {
            scope.collect(conn, version, Rows::Directories, &mut above, other_entry)?;
        }
    }
    files.sort();
    others.sort_by(|a, b| a.path.cmp(&b.path));
    above.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(RestoreSnapshot {
        version,
        files,
        others,
        above,
    })
}
