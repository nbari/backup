//! The version and the scope of a restore, read in one catalog snapshot.

use super::{
    OTHER_COLUMNS, RESTORE_COLUMNS, RestoreAttributes, RestoreSnapshot, Special, SqliteCatalog,
    completed_version_in, joined_path, other_entries, other_entry, path_bytes,
    restore_entries_with, restore_entry, subtree_bounds,
};
use crate::{
    engine::view::{Reading, ViewTarget, path_named},
    utils::{attributes::encoding, format::escaped_path},
};
use anyhow::{Context as _, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

#[cfg(test)]
mod tests;

pub(crate) struct StoredAttributeSet {
    pub data: Vec<u8>,
    pub bindings: Vec<(u32, crate::utils::hash::ContentId)>,
}

// An unsupported or omitted observation cannot authorize removing
// attributes that already exist on the restore target.
const FILE_METADATA: &str = "Entries.attrs_id,
    CASE WHEN Entries.attrs_capture = 1 AND Entries.attrs_state >= 2
         THEN 2 ELSE Entries.attrs_capture END,
    Entries.attrs_system, Entries.access_acl, Entries.default_acl, Entries.attrs_missing";

fn file_columns() -> String {
    format!("{RESTORE_COLUMNS}, {FILE_METADATA}")
}

impl SqliteCatalog {
    /// The newest publication of this catalog's own line: what a restore
    /// already has. Heads only seen elsewhere (`seen_gen`) or floors raised
    /// by evidence are not in it, so they can still offer newer copies.
    pub(crate) fn restore_generation(&self) -> Result<u64> {
        let conn = self.pool.get()?;
        Ok(u64::try_from(conn.query_row(
            "SELECT COALESCE(max(gen), 0) FROM Format1Publications",
            [],
            |row| row.get::<_, i64>(0),
        )?)?)
    }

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
        let mut selected = version
            .map(|version| {
                let name_of_system: String = tx.query_row(
                    "SELECT system FROM Versions WHERE version_id = ?1",
                    [version],
                    |row| row.get(0),
                )?;
                let system = crate::utils::file_flags::System::from_name(&name_of_system)
                    .context("Unknown system in selected version")?;
                match target {
                    None => Ok(RestoreSnapshot {
                        exact_file: false,
                        version,
                        system,
                        files: restore_entries_with(&tx, version, &file_columns())?,
                        others: other_entries(&tx, version)?,
                        above: Vec::new(),
                        directory_attributes: HashMap::new(),
                        attribute_hashes: HashMap::new(),
                    }),
                    Some((target, reading)) => scoped(&tx, name, version, system, target, reading),
                }
            })
            .transpose()?;
        if let Some(selection) = &mut selected {
            extended_attributes(&tx, selection)?;
        }
        tx.commit()?;
        Ok(selected)
    }

    pub(crate) fn restore_attribute_set(
        &self,
        id: i64,
        hash: [u8; 32],
    ) -> Result<StoredAttributeSet> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let data: Vec<u8> = tx
            .prepare_cached(
                "SELECT CASE WHEN length(data) <= ?2 THEN data END
             FROM AttributeSets WHERE set_id = ?1 AND hash = ?3",
            )?
            .query_one(
                params![id, i64::try_from(encoding::MAX_ENCODED)?, hash],
                |row| row.get(0),
            )?;
        let items = encoding::catalog::read(&data)?;
        let bindings = super::attributes::checked_bindings(&tx, id, &data, &items, &hash)?;
        tx.commit()?;
        Ok(StoredAttributeSet {
            data,
            bindings: bindings
                .into_iter()
                .map(|row| (row.item, row.identity))
                .collect(),
        })
    }
}

impl RestoreAttributes {
    pub(super) fn from_row(row: &Row<'_>, start: usize) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(start)?,
            state: row.get(start + 1)?,
            system: row.get::<_, Option<u8>>(start + 2)?.unwrap_or(0),
            access: row.get(start + 3)?,
            default: row.get(start + 4)?,
            missing: row.get(start + 5)?,
            carried: false,
        })
    }
}

fn extended_attributes(conn: &Connection, selection: &mut RestoreSnapshot) -> Result<()> {
    let mut unread = conn.prepare(
        "SELECT path, subtree FROM UnreadRoots WHERE version_id = ?1 AND reason_code != ?2",
    )?;
    let mut roots = unread.query([selection.version, super::PATH_LIMIT_REPORT])?;
    let (mut exact_roots, mut subtrees) = (HashSet::new(), HashSet::new());
    while let Some(row) = roots.next()? {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt as _};
        let path = PathBuf::from(OsString::from_vec(row.get(0)?));
        if row.get(1)? {
            subtrees.insert(path);
        } else {
            exact_roots.insert(path);
        }
    }
    let carried = |path: &Path| {
        exact_roots.contains(path)
            || (!subtrees.is_empty() && path.ancestors().any(|p| subtrees.contains(p)))
    };
    for file in &mut selection.files {
        if file.extended.access == 2 {
            file.extended.carried = file.state >= 2 || carried(&file.path);
        }
    }
    for directory in selection.others.iter().chain(&selection.above) {
        if directory.special != Special::Directory {
            continue;
        }
        for scope in exact(&directory.path) {
            let row = scope.read(conn, selection.version, Rows::DirectoryAttributes, |rows| {
                rows.next()?
                    .map(|row| RestoreAttributes::from_row(row, 0))
                    .transpose()
            })?;
            if let Some(mut attrs) = row {
                attrs.carried =
                    (attrs.access == 2 || attrs.default == 2) && carried(&directory.path);
                selection
                    .directory_attributes
                    .insert(directory.path.clone(), attrs);
                break;
            }
        }
    }
    let mut hash_of = conn.prepare(
        "SELECT CASE WHEN typeof(hash) = 'blob' AND length(hash) = 32 THEN hash END
         FROM AttributeSets WHERE set_id = ?1",
    )?;
    for id in selection
        .files
        .iter()
        .map(|file| file.extended)
        .chain(selection.directory_attributes.values().copied())
        .filter_map(|attrs| attrs.id)
    {
        if let std::collections::hash_map::Entry::Vacant(slot) =
            selection.attribute_hashes.entry(id)
            && let Some(hash) = hash_of
                .query_row([id], |row| row.get::<_, Option<[u8; 32]>>(0))
                .optional()?
                .flatten()
        {
            slot.insert(hash);
        }
    }
    Ok(())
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
    DirectoryAttributes,
}

impl Scope<'_> {
    fn sql(self, rows: Rows) -> String {
        let scope = match self {
            Self::Exact(..) => "Paths.path = ?2 AND Entries.name = ?3",
            Self::Children(_) => "Paths.path = ?2 AND Entries.name > x''",
            Self::Below(..) => "Paths.path > ?2 AND Paths.path < ?3",
        };
        let (columns, join, kind) = match rows {
            Rows::Any => (Cow::Borrowed("1"), "", ""),
            Rows::NonDirectory => (Cow::Borrowed("1"), "", "AND Entries.kind <> 'dir'"),
            Rows::Files => (
                Cow::Owned(file_columns()),
                "CROSS JOIN ContentIdentities ON ContentIdentities.content_id = Entries.content_id",
                "AND Entries.kind = 'file'",
            ),
            Rows::Others => (
                Cow::Borrowed(OTHER_COLUMNS),
                "",
                "AND Entries.kind <> 'file'",
            ),
            Rows::Directories => (Cow::Borrowed(OTHER_COLUMNS), "", "AND Entries.kind = 'dir'"),
            Rows::Specials => (
                Cow::Borrowed(OTHER_COLUMNS),
                "",
                "AND Entries.kind NOT IN ('file', 'dir')",
            ),
            Rows::DirectoryAttributes => (
                Cow::Borrowed(FILE_METADATA),
                "",
                "AND Entries.kind = 'dir' AND Entries.attrs_capture != 0",
            ),
        };
        // Drive the lookups from the byte path index, even for a catalog
        // whose statistics would favor scanning entries by version. The
        // caller selects a completed version in the same read transaction.
        format!(
            "SELECT {columns} FROM Paths
             CROSS JOIN Entries INDEXED BY sqlite_autoindex_Entries_1 ON Entries.path_id = Paths.path_id
             {join}
             LEFT JOIN Ends USING (entry_id)
             WHERE {scope} {kind}
               AND Entries.first_version <= ?1
               AND (Ends.last_version IS NULL OR Ends.last_version >= ?1)"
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
             LEFT JOIN Ends USING (entry_id)
             WHERE Entries.entry_id = ?1 AND Entries.kind = 'file'
               AND Entries.first_version <= ?2
               AND (Ends.last_version IS NULL OR Ends.last_version >= ?2)";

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
    system: crate::utils::file_flags::System,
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
        exact_file: shadowed && files.len() == 1 && others.is_empty(),
        version,
        system,
        files,
        others,
        above,
        directory_attributes: HashMap::new(),
        attribute_hashes: HashMap::new(),
    })
}
