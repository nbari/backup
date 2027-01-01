//! Every table and column of the catalog, and what the export does with it:
//! copied into a column of the export, or left out, and of which class.
//!
//! A new table or column of the catalog is classified here in the commit
//! that adds it; the test below fails otherwise, and also when an entry
//! names a column the catalog no longer has.

/// Why a column is what it is to an export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Class {
    /// Needed to browse the history: the tree, its versions, where they are held.
    Browse,
    /// Sensitive though not key material: content and chunk identities,
    /// owners, device and inode numbers, free text, the configuration.
    Sensitive,
    /// Key material: keys, wraps, the public key.
    Key,
    /// What names or reaches a destination: its target, endpoint, region,
    /// credentials.
    Destination,
    /// Bookkeeping of the store and of publications: no browse value, and it
    /// links an export to objects at the store.
    Evidence,
}

/// What the export does with one column of the catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Disposition {
    /// Copied, possibly renamed or derived, into the export's `to`
    /// (`Table.column`).
    Exported { to: &'static str, class: Class },
    /// Not in the export. It may still be read to derive what is: the size of
    /// a content, the count and length of the packs on record, whether a
    /// version is sealed.
    Left(Class),
}

use Class::{Destination as D, Evidence as E, Key as K, Sensitive as S};
use Disposition::Left;

const fn to(to: &'static str) -> Disposition {
    Disposition::Exported {
        to,
        class: Class::Browse,
    }
}

/// The tables of the working catalog, each with every one of its columns.
pub(crate) const INVENTORY: &[(&str, &[(&str, Disposition)])] = &[
    (
        "CatalogObjects",
        &[
            ("dest_id", Left(E)),
            ("kind", Left(E)),
            ("hash", Left(E)),
            ("len", Left(E)),
            ("first_gen", Left(E)),
            ("last_gen", Left(E)),
        ],
    ),
    (
        "PackReads",
        &[
            ("dest_id", Left(E)),
            ("pack_id", Left(E)),
            ("read_at", Left(E)),
        ],
    ),
    (
        "LostChunks",
        &[
            ("chunk_id", Left(E)),
            ("accepted_at", Left(E)),
            ("shown_version", Left(E)),
        ],
    ),
    // Attribute names and values, and evidence of equality between entries.
    (
        "AttributeContents",
        &[
            ("set_id", Left(S)),
            ("item", Left(S)),
            ("content_id", Left(S)),
        ],
    ),
    (
        "AttributeSets",
        &[("set_id", Left(S)), ("hash", Left(S)), ("data", Left(S))],
    ),
    // Keyed chunk ids: partial equality between files.
    (
        "Chunks",
        &[("chunk_id", Left(S)), ("hash", Left(S)), ("size", Left(S))],
    ),
    // Config holds the pinned backup identity and public certificate fields.
    ("Config", &[("name", Left(K)), ("value", Left(K))]),
    // Manifests: which files share chunks, how they were edited.
    (
        "ContentChunks",
        &[
            ("content_id", Left(S)),
            ("seq", Left(S)),
            ("chunk_id", Left(S)),
            ("offset", Left(S)),
        ],
    ),
    // A content id is the equality of contents across files and versions;
    // its size is the size of the file.
    (
        "Contents",
        &[
            ("content_id", Left(S)),
            ("form", Left(S)),
            ("hash", Left(S)),
            ("chunk_id", Left(S)),
            ("size", Left(S)),
            ("chunks", Left(S)),
            ("profile", Left(S)),
        ],
    ),
    (
        "DeleteAttemptCounter",
        &[("singleton", Left(E)), ("next_attempt", Left(E))],
    ),
    // Object names at the store, marker identities, free text.
    (
        "DeleteIntents",
        &[
            ("intent_id", Left(E)),
            ("ident", Left(E)),
            ("kind", Left(E)),
            ("name", Left(E)),
            ("receipt", Left(E)),
            ("hash", Left(E)),
            ("object_len", Left(E)),
            ("generation", Left(E)),
            ("attempt", Left(E)),
            ("barrier_gen", Left(E)),
            ("state", Left(E)),
            ("confirmed", Left(E)),
            ("active", Left(E)),
            ("reason", Left(E)),
            // Provider identity and deletion progress, not browse history.
            ("delete_mode", Left(E)),
            ("version_id", Left(E)),
            ("dispatch_started", Left(E)),
            ("wait_kind", Left(E)),
            ("retry_at", Left(E)),
            ("head_wire", Left(K)),
        ],
    ),
    // Publication credit is used to derive the seal.
    (
        "DestinationAttempts",
        &[
            ("dest_id", Left(E)),
            ("publication_fresh", Left(E)),
            ("pack_hold_dirty", Left(E)),
            ("prune_barrier_gen", Left(E)),
        ],
    ),
    (
        "Destinations",
        &[
            ("dest_id", to("Destinations.dest")),
            ("kind", to("Destinations.kind")),
            ("target", Left(D)),
            ("created_at", Left(S)),
            ("ident", Left(S)),
            ("floor_gen", Left(E)),
            ("floor_head", Left(E)),
            ("s3_retention_mode", Left(D)),
            ("s3_retention_days", Left(D)),
            ("host_can_delete", Left(D)),
            ("term_seen", Left(E)),
            ("size_limit", Left(D)),
        ],
    ),
    // The layout and digests of sealed chunks.
    (
        "Encodings",
        &[
            ("enc_id", Left(E)),
            ("chunk_id", Left(E)),
            ("key_id", Left(E)),
            ("seq", Left(E)),
            ("codec", Left(E)),
            ("enc_len", Left(E)),
            ("enc_hash", Left(E)),
        ],
    ),
    // The tree and its history. Owners tell the accounts of the host,
    // device numbers and link groups the identity of files on disk.
    (
        "Entries",
        &[
            ("entry_id", to("Entries.id")),
            ("attrs_id", Left(S)),
            ("attrs_state", Left(S)),
            ("acl_state", Left(S)),
            ("flags_state", Left(S)),
            ("attrs_capture", Left(S)),
            ("btime_sec", Left(S)),
            ("btime_nsec", Left(S)),
            ("flags", Left(S)),
            ("user_name_id", Left(S)),
            ("group_name_id", Left(S)),
            ("is_active", Left(E)),
            ("attrs_missing", Left(S)),
            ("attrs_system", Left(S)),
            ("access_acl", Left(S)),
            ("default_acl", Left(S)),
            ("path_id", to("Entries.dir")),
            ("name", to("Entries.name")),
            ("kind", to("Entries.kind")),
            ("content_id", Left(S)),
            ("target", to("Entries.link")),
            ("rdev_major", Left(S)),
            ("rdev_minor", Left(S)),
            ("first_version", to("Entries.first_version")),
            ("mode", to("Entries.mode")),
            ("uid", Left(S)),
            ("gid", Left(S)),
            ("mtime_sec", to("Entries.mtime_sec")),
            ("mtime_nsec", to("Entries.mtime_nsec")),
            ("state", to("Entries.torn")),
            ("size", to("Entries.size")),
            ("link_group", Left(S)),
        ],
    ),
    (
        "Ends",
        &[
            ("entry_id", Left(E)),
            ("last_version", to("Entries.last_version")),
        ],
    ),
    (
        "Names",
        &[("name_id", Left(S)), ("kind", Left(S)), ("name", Left(S))],
    ),
    (
        "ImageExpiry",
        &[
            ("table_name", Left(E)),
            ("first_id", Left(E)),
            ("second_id", Left(E)),
            ("expired_at", Left(E)),
        ],
    ),
    (
        "ImageMark",
        &[
            ("one", Left(E)),
            ("revision", Left(E)),
            ("rebuilt_revision", Left(E)),
            ("rebuild_id", Left(E)),
            ("backup_id", Left(E)),
            ("floors", Left(E)),
            ("names_len", Left(E)),
            ("names_digest", Left(E)),
            ("content_len", Left(E)),
            ("content_digest", Left(E)),
            ("checked_at", Left(E)),
            ("checked_hash", Left(E)),
            ("names_private_expired_at", Left(E)),
            ("content_private_expired_at", Left(E)),
        ],
    ),
    (
        "PrunedVersions",
        &[("version_id", Left(E)), ("created_gen", Left(E))],
    ),
    (
        "Generations",
        &[
            ("one", Left(E)),
            ("copies_changed_gen", Left(E)),
            ("losses", Left(E)),
        ],
    ),
    // Where a version is held; `seal_gen` is read to tell whether it is
    // sealed there.
    (
        "HeldVersions",
        &[
            ("version_id", to("Holdings.version")),
            ("dest_id", to("Holdings.dest")),
            ("held_at", to("Holdings.held_at")),
            ("seal_gen", Left(E)),
        ],
    ),
    (
        "Keys",
        &[
            ("key_id", Left(K)),
            ("ident", Left(K)),
            ("session_id", Left(K)),
        ],
    ),
    // Hard-link sets: the identity of files on disk.
    (
        "LinkGroups",
        &[("link_group", Left(S)), ("first_version", Left(S))],
    ),
    // Device and inode numbers and volume identities: a fingerprint of the
    // host's disks.
    (
        "MountPoints",
        &[
            ("version_id", Left(S)),
            ("path", Left(S)),
            ("dev", Left(S)),
            ("ino", Left(S)),
            ("volume_id", Left(S)),
        ],
    ),
    // Counted copies are summed per destination into `Destinations.packs`
    // and `Destinations.bytes`, by their `state`; nothing of a copy itself.
    (
        "PackCopies",
        &[
            ("pack_id", Left(E)),
            ("dest_id", Left(E)),
            ("state", Left(E)),
            ("recorded_gen", Left(E)),
            ("retired_gen", Left(E)),
            ("uploaded_at", Left(E)),
            ("verified_at", Left(E)),
        ],
    ),
    (
        "PackEntries",
        &[
            ("pack_id", Left(E)),
            ("offset", Left(E)),
            ("enc_id", Left(E)),
        ],
    ),
    // A pack's hash is its object name at the store; its length is summed
    // into `Destinations.bytes`.
    (
        "Packs",
        &[
            ("pack_id", Left(E)),
            ("hash", Left(E)),
            ("len", Left(E)),
            ("body_len", Left(E)),
            ("orphaned", Left(E)),
        ],
    ),
    // The directories of the tree.
    (
        "Paths",
        &[("path_id", to("Dirs.dir")), ("path", to("Dirs.path"))],
    ),
    // Key material and its state: the recipients' public keys, the slots
    // that carry the naming and catalog keys to them, and whether each is
    // being added, active or being removed.
    (
        "Recipients",
        &[
            ("recipient_id", Left(K)),
            ("public_key", Left(K)),
            ("state", Left(K)),
            ("slot", Left(K)),
            ("suite", Left(K)),
            ("role", Left(K)),
            ("name", Left(K)),
            ("added_at", Left(K)),
        ],
    ),
    (
        "Format1State",
        &[
            ("one", Left(K)),
            ("backup_id", Left(K)),
            ("term", Left(K)),
            ("term_salt", Left(K)),
            ("first_gen", Left(K)),
            ("epoch", Left(K)),
            ("writer_digest", Left(K)),
            ("open_ident", Left(K)),
            ("seen_gen", Left(E)),
            ("outranked", Left(E)),
            ("changing_recipient", Left(K)),
            ("changing_certificate", Left(K)),
        ],
    ),
    (
        "GivenUpHeads",
        &[
            ("backup_id", Left(K)),
            ("ident", Left(E)),
            ("name", Left(E)),
            ("digest", Left(E)),
            ("len", Left(E)),
            ("version_id", Left(E)),
            ("floor_gen", Left(E)),
            ("floor_head", Left(E)),
            ("reason", Left(E)),
        ],
    ),
    (
        "Format1Publications",
        &[
            ("gen", Left(E)),
            ("term", Left(E)),
            ("term_salt", Left(E)),
            ("epoch", Left(E)),
            ("parent", Left(E)),
            ("published_at", Left(E)),
            ("latest_version", Left(E)),
            ("image_commitment", Left(E)),
            ("acknowledged", Left(E)),
        ],
    ),
    (
        "Format1PublicationHeads",
        &[
            ("dest_id", Left(E)),
            ("gen", Left(E)),
            ("head", Left(E)),
            ("head_hash", Left(E)),
            ("manifest_hash", Left(E)),
            ("manifest_len", Left(E)),
            ("baseline_hash", Left(E)),
            ("stage", Left(E)),
            ("state", Left(E)),
            ("sent", Left(E)),
        ],
    ),
    (
        "Format1PublicationPieces",
        &[
            ("dest_id", Left(E)),
            ("gen", Left(E)),
            ("hash", Left(E)),
            ("len", Left(E)),
            ("staged", Left(E)),
        ],
    ),
    (
        "Format1Removals",
        &[("recipient_id", Left(K)), ("epoch", Left(E))],
    ),
    (
        "RemovedDestinations",
        &[
            ("ident", Left(D)),
            ("layout", Left(D)),
            ("dest_id", Left(E)),
            ("floor_gen", Left(E)),
            ("floor_head", Left(E)),
            ("term_seen", Left(E)),
            ("prune_barrier_gen", Left(E)),
        ],
    ),
    (
        "RemovedCatalogObjects",
        &[
            ("ident", Left(D)),
            ("layout", Left(D)),
            ("kind", Left(E)),
            ("hash", Left(E)),
            ("len", Left(E)),
            ("first_gen", Left(E)),
            ("last_gen", Left(E)),
        ],
    ),
    (
        "RemovedPublicationHeads",
        &[
            ("ident", Left(D)),
            ("layout", Left(D)),
            ("gen", Left(E)),
            ("head_hash", Left(E)),
            ("manifest_hash", Left(E)),
            ("manifest_len", Left(E)),
            ("state", Left(E)),
            ("sent", Left(E)),
        ],
    ),
    (
        "RemovedPublicationPieces",
        &[
            ("ident", Left(D)),
            ("layout", Left(D)),
            ("gen", Left(E)),
            ("hash", Left(E)),
            ("len", Left(E)),
            ("staged", Left(E)),
        ],
    ),
    ("SessionIdents", &[("ident", Left(K))]),
    (
        "Sessions",
        &[
            ("session_id", Left(K)),
            ("ident", Left(K)),
            ("created_at", Left(K)),
            ("term", Left(K)),
            ("epoch", Left(K)),
        ],
    ),
    (
        "SessionWraps",
        &[
            ("session_id", Left(K)),
            ("recipient_id", Left(K)),
            ("enc", Left(K)),
            ("wrapped", Left(K)),
        ],
    ),
    // Inode, device and change time, link counts: derived state.
    (
        "StatCache",
        &[
            ("entry_id", Left(S)),
            ("size", Left(S)),
            ("mtime_ns", Left(S)),
            ("ctime_ns", Left(S)),
            ("ino", Left(S)),
            ("dev", Left(S)),
            ("nlink", Left(S)),
            ("racy", Left(S)),
            ("weak", Left(S)),
            ("attrs_seen", Left(E)),
        ],
    ),
    // What a version carried without reading it; the reason is free text
    // from an error, of which nothing can be promised.
    (
        "UnreadRoots",
        &[
            ("version_id", to("Unread.version")),
            ("path", to("Unread.path")),
            ("subtree", to("Unread.subtree")),
            ("reason_code", Left(S)),
            ("detail", Left(S)),
            ("unread_kind", Left(E)),
        ],
    ),
    // Completed versions only; a pruned one is not exported at all.
    (
        "Versions",
        &[
            ("version_id", to("Versions.version")),
            ("started_at", to("Versions.started_at")),
            ("scanned_at", Left(S)),
            ("as_of", Left(S)),
            ("label", Left(S)),
            ("pinned", Left(E)),
            ("system", Left(S)),
            ("files_read", Left(E)),
            ("files_carried", Left(E)),
            ("files_unread", Left(E)),
            ("files_torn", Left(E)),
            ("meta_omitted", Left(E)),
            ("completed_at", to("Versions.completed_at")),
            ("created_gen", Left(E)),
            ("needs_gen", Left(E)),
        ],
    ),
    (
        "WriteIntents",
        &[
            ("pack_id", Left(E)),
            ("dest_id", Left(E)),
            ("state", Left(E)),
            ("attempt", Left(E)),
            ("created_at", Left(E)),
        ],
    ),
    // The configuration now, not history: a source root is in the tree as
    // its own entry.
    ("Excludes", &[("pattern", Left(S)), ("added_at", Left(S))]),
    (
        "Sources",
        &[
            ("source_id", Left(S)),
            ("kind", Left(S)),
            ("path", Left(S)),
            ("explicit", Left(S)),
            ("profile", Left(S)),
            ("added_at", Left(S)),
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::sqlite::CATALOG_FORMAT,
        engine::create::{CreateBackupRequest, created},
    };
    use anyhow::Result;
    use rusqlite::{Connection, OpenFlags};
    use std::{collections::BTreeSet, path::PathBuf};

    /// Every column of every table of `schema`, generated ones included
    /// (`pragma_table_info` leaves those out).
    fn columns(conn: &Connection, schema: &str) -> Result<BTreeSet<(String, String)>> {
        let mut tables = conn.prepare(&format!(
            "SELECT name FROM {schema}.sqlite_schema
             WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"
        ))?;
        let tables = tables
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut columns = BTreeSet::new();
        let mut info = conn.prepare("SELECT name FROM pragma_table_xinfo(?1, ?2)")?;
        for table in tables {
            for column in info.query_map([&table, schema], |row| row.get::<_, String>(0))? {
                columns.insert((table.clone(), column?));
            }
        }
        Ok(columns)
    }

    /// Every column of a catalog that `new` makes is in the inventory, and
    /// every column of the inventory is in the catalog: a table or column
    /// that is added without being classified fails here, as does one that
    /// is gone. No key material and nothing of a destination's whereabouts is
    /// exported, and every exported column has its place in the export.
    /// A catalog that `new` makes, in a directory of its own.
    fn catalog() -> Result<(tempfile::TempDir, PathBuf)> {
        let dir = crate::engine::testing::temp_config()?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: dir.path().to_path_buf(),
            directories: vec![PathBuf::from("/srv/data")],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let path = dir.path().join("t.db");
        Ok((dir, path))
    }

    /// Every (table, column) the inventory lists.
    fn listed() -> BTreeSet<(String, String)> {
        INVENTORY
            .iter()
            .flat_map(|(table, columns)| {
                columns
                    .iter()
                    .map(|(column, _)| ((*table).to_string(), (*column).to_string()))
            })
            .collect()
    }

    #[test]
    fn the_inventory_is_every_column_of_the_catalog() -> Result<()> {
        let (_dir, path) = catalog()?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let format: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(format, CATALOG_FORMAT);

        let listed = listed();
        let entries: usize = INVENTORY.iter().map(|(_, columns)| columns.len()).sum();
        assert_eq!(listed.len(), entries, "a column is listed twice");
        assert_eq!(columns(&conn, "main")?, listed);

        let export = Connection::open_in_memory()?;
        export.execute_batch(super::super::build::SCHEMA)?;
        let exported = columns(&export, "main")?;
        for (table, columns) in INVENTORY {
            for (column, disposition) in *columns {
                match disposition {
                    Disposition::Exported { to, class } => {
                        assert!(
                            !matches!(class, Class::Key | Class::Destination),
                            "{table}.{column}"
                        );
                        let (into, field) = to.split_once('.').unwrap_or((to, ""));
                        assert!(
                            exported.contains(&(into.to_string(), field.to_string())),
                            "{table}.{column} goes to {to}, which the export does not have"
                        );
                    }
                    Disposition::Left(_) => {}
                }
            }
        }
        Ok(())
    }

    /// A generated column added to a catalog table is a column the inventory
    /// does not list: the test above would fail on it.
    #[test]
    fn a_generated_column_is_a_column() -> Result<()> {
        let (_dir, path) = catalog()?;
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "ALTER TABLE Entries ADD COLUMN probe INTEGER GENERATED ALWAYS AS (mode + 1) VIRTUAL",
        )?;
        let unlisted: Vec<(String, String)> = columns(&conn, "main")?
            .difference(&listed())
            .cloned()
            .collect();
        assert_eq!(unlisted, [("Entries".to_string(), "probe".to_string())]);
        Ok(())
    }
}
