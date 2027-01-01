//! Intern a checked set and keep only its identity in entry history.

use crate::utils::{
    attributes::{
        ACL_KIND, CAPABILITY, INCOMPLETE, LIMIT, RECORDED, REFUSED, SYSTEM, State, UNKNOWN,
        UNSTABLE,
        encoding::{self, catalog},
    },
    hash::ContentId,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::collections::{HashMap, hash_map::Entry};

pub(super) const SCHEMA: &str = "
    CREATE TABLE AttributeSets (
        set_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (set_id > 0),
        hash BLOB NOT NULL CHECK (length(hash) = 32),
        data BLOB NOT NULL
    ) STRICT;
    CREATE TABLE AttributeContents (
        set_id INTEGER NOT NULL REFERENCES AttributeSets(set_id) ON DELETE CASCADE,
        item INTEGER NOT NULL CHECK (item BETWEEN 0 AND 4294967295),
        content_id INTEGER NOT NULL REFERENCES Contents(content_id),
        PRIMARY KEY (set_id, item)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX idx_attributecontents_content ON AttributeContents(content_id);
    CREATE UNIQUE INDEX idx_attrs_hash ON AttributeSets(hash);
    ALTER TABLE Entries ADD COLUMN attrs_capture INTEGER NOT NULL DEFAULT 0 CHECK (attrs_capture BETWEEN 0 AND 2);
    ALTER TABLE Entries ADD COLUMN access_acl INTEGER NOT NULL DEFAULT 0 CHECK (access_acl BETWEEN 0 AND 3);
    ALTER TABLE Entries ADD COLUMN default_acl INTEGER NOT NULL DEFAULT 0 CHECK (default_acl BETWEEN 0 AND 3);
    ALTER TABLE Entries ADD COLUMN attrs_missing INTEGER NOT NULL DEFAULT 0 CHECK (attrs_missing BETWEEN 0 AND 63);
    ALTER TABLE Entries ADD COLUMN attrs_system INTEGER CHECK (attrs_system BETWEEN 1 AND 3);
    ALTER TABLE StatCache ADD COLUMN attrs_seen INTEGER NOT NULL DEFAULT 0 CHECK (attrs_seen IN (0, 1));
    CREATE INDEX idx_entries_attrs ON Entries(attrs_id) WHERE attrs_id IS NOT NULL;
    CREATE INDEX idx_entries_active_attrs ON Entries(entry_id)
        WHERE is_active = 1 AND attrs_id IS NOT NULL;
    CREATE INDEX idx_entries_active_attr_set ON Entries(attrs_id)
        WHERE is_active = 1 AND attrs_id IS NOT NULL;
    CREATE INDEX idx_entries_attrs_missing ON Entries(entry_id)
        WHERE is_active = 1 AND attrs_missing != 0;
";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Metadata {
    pub id: Option<i64>,
    pub state: i64,
    pub access: i64,
    pub default: i64,
    pub missing: u8,
    pub system: Option<u8>,
    pub attrs_state: u8,
    pub acl_state: u8,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            id: None,
            state: 0,
            access: 0,
            default: 0,
            missing: 0,
            system: None,
            attrs_state: State::Omitted as u8,
            acl_state: State::Omitted as u8,
        }
    }
}

impl Metadata {
    pub(super) fn staged(
        row: &Row<'_>,
        first: usize,
        states: usize,
    ) -> rusqlite::Result<Option<Self>> {
        let Some(state) = row.get(first)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            state,
            access: row.get(first + 1)?,
            default: row.get(first + 2)?,
            missing: row.get(first + 3)?,
            system: row.get(first + 4)?,
            id: row.get(first + 5)?,
            attrs_state: row.get(states)?,
            acl_state: row.get(states + 1)?,
        }))
    }

    pub(super) fn access_unconfirmed(mut self, conn: &Connection, directory: bool) -> Result<Self> {
        if self.access == RECORDED {
            let id = self.id.context("Recorded access ACL has no set")?;
            let data = set_bytes(conn, id)?;
            let mut items = catalog::read(&data)?;
            let old_index = items
                .iter()
                .position(catalog::access_acl)
                .context("Attribute set has no access ACL to remove")?;
            items.remove(old_index);
            self.id = if items.is_empty() {
                None
            } else {
                let mut references = bindings(conn, id)?;
                for reference in &mut references {
                    if reference.item >= u32::try_from(old_index)? {
                        ensure!(
                            reference.item != u32::try_from(old_index)?,
                            "Indirect access ACL"
                        );
                        reference.item -= 1;
                    }
                }
                Some(intern(conn, &catalog::write(&items)?, &references)?)
            };
        }
        self.access = UNKNOWN;
        self.acl_state = State::Unreadable as u8;
        self.state = INCOMPLETE;
        self.missing |= UNSTABLE;
        self.system.get_or_insert(SYSTEM);
        if directory && self.default == 0 {
            self.default = UNKNOWN;
        }
        Ok(self)
    }

    pub(super) fn write(self, conn: &Connection, entry: i64, sets: &mut Sets) -> Result<()> {
        let observed = self
            .id
            .map(|id| sets.observed(conn, id))
            .transpose()?
            .unwrap_or_default();
        if self.access == RECORDED {
            let expected = observed.access;
            let mode = conn
                .prepare_cached("SELECT mode & 511 FROM Entries WHERE entry_id = ?1")?
                .query_row([entry], |row| row.get::<_, u32>(0))?;
            ensure!(
                observed.denying || expected == Some(mode),
                "Access ACL disagrees with the entry's mode"
            );
        }
        if self != Self::default() {
            conn.prepare_cached(
                "UPDATE Entries SET attrs_id = ?1, attrs_capture = ?2, access_acl = ?3, default_acl = ?4,
                 attrs_missing = ?5, attrs_system = ?6, attrs_state = ?7, acl_state = ?8
                 WHERE entry_id = ?9",
            )?
            .execute(params![
                self.id, self.state, self.access, self.default, self.missing, self.system,
                self.attrs_state, self.acl_state, entry
            ])?;
        }
        Ok(())
    }

    pub(super) fn omitted(self) -> bool {
        self.attrs_state >= State::Unsupported as u8
            || self.acl_state >= State::Unsupported as u8
            || self.missing != 0
    }
}

/// Record a look at `entry` as a scan does.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn record_look(
    conn: &Connection,
    entry: i64,
    look: &crate::utils::attributes::Snapshot,
) -> Result<Metadata> {
    let id = look
        .data
        .as_deref()
        .map(|data| {
            let (data, bindings) =
                prepare_set(data, |_| anyhow::bail!("Unexpected indirect value"))?;
            intern(conn, &data, &bindings)
        })
        .transpose()?;
    let attrs = Metadata {
        id,
        state: look.state,
        access: look.access,
        default: look.default,
        missing: look.missing,
        system: Some(look.system),
        attrs_state: look.attrs_state as u8,
        acl_state: look.acl_state as u8,
    };
    attrs.write(conn, entry, &mut Sets::default())?;
    Ok(attrs)
}

/// Cache only catalog identities and ACL modes, never the set payloads.
#[derive(Default)]
pub(super) struct Sets {
    transferred: HashMap<i64, i64>,
    observed: HashMap<i64, ObservedSet>,
}

impl Sets {
    pub(super) fn transfer(
        &mut self,
        conn: &Connection,
        scratch: &Connection,
        mut attrs: Metadata,
    ) -> Result<Metadata> {
        if let Some(id) = attrs.id {
            attrs.id = Some(match self.transferred.entry(id) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let data = set_bytes(scratch, id)?;
                    let observed = ObservedSet::read(&data)?;
                    let bindings = staged_bindings(scratch, id)?;
                    let catalog_id = intern(conn, &data, &bindings)?;
                    self.observed.insert(catalog_id, observed);
                    *entry.insert(catalog_id)
                }
            });
        }
        Ok(attrs)
    }

    fn observed(&mut self, conn: &Connection, id: i64) -> Result<ObservedSet> {
        Ok(match self.observed.entry(id) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => *entry.insert(ObservedSet::read(&set_bytes(conn, id)?)?),
        })
    }
}

#[derive(Clone, Copy, Default)]
struct ObservedSet {
    access: Option<u32>,
    /// An ACL that has no mode of its own.
    denying: bool,
}

impl ObservedSet {
    fn read(data: &[u8]) -> Result<Self> {
        let items = catalog::read(data)?;
        Ok(Self {
            access: catalog::access_mode(&items),
            denying: items.iter().any(catalog::denying_acl),
        })
    }
}

pub(super) fn set_bytes(conn: &Connection, id: i64) -> Result<Vec<u8>> {
    Ok(conn.prepare_cached(
        "SELECT CASE WHEN length(data) <= ?2 THEN data END FROM AttributeSets WHERE set_id = ?1",
    )?.query_row(params![id, i64::try_from(encoding::MAX_ENCODED)?], |row| row.get(0))?)
}

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub item: u32,
    pub content: i64,
    pub identity: ContentId,
}

#[cfg(test)]
fn prepare_set(
    data: &[u8],
    mut store: impl FnMut(&[u8]) -> Result<(i64, ContentId)>,
) -> Result<(Vec<u8>, Vec<Binding>)> {
    let mut references = Vec::new();
    let data = catalog::captured(data, |item, bytes| {
        let (content, identity) = store(bytes)?;
        references.push(Binding {
            item,
            content,
            identity,
        });
        Ok(())
    })?;
    Ok((data, references))
}

pub(super) fn intern(conn: &Connection, data: &[u8], bindings: &[Binding]) -> Result<i64> {
    let hash = set_hash(data, bindings)?;
    let exists = conn
        .prepare_cached(
            "SELECT set_id, CASE WHEN length(data) = ?2 THEN data END
             FROM AttributeSets WHERE hash = ?1",
        )?
        .query_row(params![hash.as_bytes(), i64::try_from(data.len())?], |row| {
            let matches = matches!(row.get_ref(1)?, rusqlite::types::ValueRef::Blob(stored) if stored == data);
            Ok((row.get::<_, i64>(0)?, matches))
        })
        .optional()?;
    if let Some((id, matches)) = exists {
        ensure!(matches, "Different attribute sets share a hash");
        return Ok(id);
    }
    conn.prepare_cached("INSERT INTO AttributeSets(hash, data) VALUES (?1, ?2)")?
        .execute(params![hash.as_bytes(), data])?;
    let id = conn.last_insert_rowid();
    let mut insert = conn.prepare_cached(
        "INSERT INTO AttributeContents(set_id, item, content_id) VALUES (?1, ?2, ?3)",
    )?;
    for binding in bindings {
        insert.execute(params![id, binding.item, binding.content])?;
    }
    Ok(id)
}

pub(super) fn stage(
    conn: &Connection,
    look: &crate::utils::attributes::Snapshot,
    mut store: impl FnMut(&mut dyn std::io::Read) -> Result<(i64, ContentId)>,
) -> Result<Option<i64>> {
    let data = look.data.as_deref().map(Vec::as_slice);
    if data.is_none() && look.indirect.is_empty() {
        return Ok(None);
    }
    let mut bindings = Vec::new();
    let data =
        catalog::captured_items(look.system, data, &look.indirect, |item, bytes, staged| {
            let (content, identity) = if let Some(mut bytes) = bytes {
                store(&mut bytes)?
            } else {
                store(&mut staged.context("Missing captured value")?.reader())?
            };
            bindings.push(Binding {
                item,
                content,
                identity,
            });
            Ok(())
        })?;
    let id = intern(conn, &data, &bindings)?;
    let mut insert = conn
        .prepare_cached("INSERT OR REPLACE INTO StagedAttributeContents VALUES (?1, ?2, ?3, ?4)")?;
    for binding in bindings {
        insert.execute(params![id, binding.item, binding.content, binding.identity])?;
    }
    Ok(Some(id))
}

fn set_hash(data: &[u8], references: &[Binding]) -> Result<blake3::Hash> {
    let mut hash = blake3::Hasher::new();
    hash.update(data);
    for binding in references {
        hash.update(&binding.item.to_be_bytes());
        hash.update(&[binding.identity.form()]);
        hash.update(
            binding
                .identity
                .digest()
                .context("Empty indirect attribute")?,
        );
    }
    Ok(hash.finalize())
}

fn staged_bindings(conn: &Connection, set: i64) -> Result<Vec<Binding>> {
    let mut stmt = conn.prepare_cached(
        "SELECT item, content_id, identity FROM StagedAttributeContents
         WHERE set_id = ?1 ORDER BY item",
    )?;
    Ok(stmt
        .query_map([set], read_binding)?
        .collect::<rusqlite::Result<_>>()?)
}

fn read_binding(row: &Row<'_>) -> rusqlite::Result<Binding> {
    Ok(Binding {
        item: row.get(0)?,
        content: row.get(1)?,
        identity: row.get(2)?,
    })
}

fn bindings(conn: &Connection, set: i64) -> Result<Vec<Binding>> {
    let mut stmt = conn.prepare_cached(
        "SELECT ac.item, ac.content_id, ci.identity FROM AttributeContents AS ac
         CROSS JOIN ContentIdentities AS ci USING (content_id)
         WHERE ac.set_id = ?1 ORDER BY ac.item",
    )?;
    Ok(stmt
        .query_map([set], read_binding)?
        .collect::<rusqlite::Result<_>>()?)
}

pub(super) fn checked_bindings(
    conn: &Connection,
    id: i64,
    data: &[u8],
    items: &[catalog::Item<'_>],
    hash: &[u8],
) -> Result<Vec<Binding>> {
    let mut stmt = conn.prepare_cached(
        "SELECT ac.item, ac.content_id, ci.identity, f.size FROM AttributeContents AS ac
         CROSS JOIN Contents AS f USING (content_id)
         CROSS JOIN ContentIdentities AS ci USING (content_id)
         WHERE ac.set_id = ?1 ORDER BY ac.item",
    )?;
    let mut rows = stmt.query([id])?;
    let mut references = Vec::new();
    for (index, item) in items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.value.is_none())
    {
        let row = rows.next()?.context("Indirect attribute has no content")?;
        let binding = read_binding(row)?;
        ensure!(
            usize::try_from(binding.item)? == index
                && u64::try_from(row.get::<_, i64>(3)?)? == item.size,
            "Indirect attribute has the wrong content"
        );
        references.push(binding);
    }
    ensure!(
        rows.next()?.is_none(),
        "Unexpected indirect attribute binding"
    );
    ensure!(
        set_hash(data, &references)?.as_bytes() == hash,
        "Wrong attribute set hash"
    );
    Ok(references)
}

pub(super) fn check(conn: &Connection) -> Result<()> {
    let mut sets = conn.prepare(
        "SELECT set_id, CASE WHEN length(hash) = 32 THEN hash END,
                CASE WHEN length(data) <= ?1 THEN data END
         FROM AttributeSets ORDER BY set_id",
    )?;
    let mut rows = sets.query([i64::try_from(encoding::MAX_ENCODED)?])?;
    let mut users = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM Entries AS e CROSS JOIN LiveEntries USING (entry_id)
            WHERE e.attrs_id = ?1
              AND ((e.access_acl = 2) != ?2 OR (e.default_acl = 2) != ?3
                   OR (e.acl_state = 1 AND NOT ?4)
                   OR (?5 AND e.attrs_system != 2) OR (?6 AND e.attrs_system = 2)))",
    )?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let hash = row.get_ref(1)?.as_blob()?;
        let data = row.get_ref(2)?.as_blob()?;
        let items = catalog::read(data)?;
        let access = items
            .iter()
            .filter(|item| catalog::access_acl(item))
            .count();
        ensure!(access <= 1, "Attribute set {id} has two access ACLs");
        let access = access == 1;
        let default = items
            .iter()
            .any(|item| item.kind == encoding::POSIX_DEFAULT);
        // An ACL of macOS is of macOS only, and the others never are.
        let macos = items.iter().any(|item| item.kind == encoding::MACOS_ACL);
        let other = default || (access && !macos);
        checked_bindings(conn, id, data, &items, hash)
            .with_context(|| format!("Invalid attribute set {id}"))?;
        let invalid: bool = users.query_row(
            params![id, access, default, access || default, macos, other],
            |row| row.get(0),
        )?;
        ensure!(
            !invalid,
            "Attribute set {id} disagrees with its entries' platform, ACL states or mode"
        );
    }
    let invalid: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM Entries AS e WHERE
             (link_group IS NOT NULL AND kind != 'file')
             OR attrs_capture NOT BETWEEN 0 AND 2
             OR attrs_missing NOT BETWEEN 0 AND 63
             OR (attrs_capture = 0) != (attrs_system IS NULL)
             OR attrs_system NOT BETWEEN 1 AND 3
             OR (attrs_capture = 2) != (attrs_missing != 0)
             OR access_acl NOT BETWEEN 0 AND 3
             OR default_acl NOT BETWEEN 0 AND 3
             OR (kind != 'dir' AND default_acl != 0)
             OR (kind NOT IN ('dir','file') AND attrs_capture != 0)
             OR (attrs_capture = 0 AND (access_acl != 0 OR default_acl != 0))
             OR (attrs_capture != 0 AND (access_acl = 0 OR (kind = 'dir' AND default_acl = 0)))
             OR ((access_acl = 3 OR default_acl = 3) AND (attrs_missing & ?1) = 0
                 AND (attrs_system != 1 OR (attrs_missing & ?4) = 0))
             OR ((attrs_missing & ?2) != 0 AND access_acl != 3 AND default_acl != 3)
             OR ((attrs_missing & ?3) != 0 AND attrs_system != 1)
             OR (attrs_system = 2 AND default_acl = 2)
             OR (attrs_id IS NULL AND (attrs_state = 1 OR acl_state = 1))
             -- The states are all that the archive has of a loss.
             OR (acl_state != 3 AND (access_acl = 3 OR default_acl = 3))
             OR (attrs_missing != 0 AND attrs_state != 3 AND acl_state != 3)
             OR (acl_state NOT IN (1, 3) AND (access_acl = 2 OR default_acl = 2))
             OR (attrs_id IS NOT NULL AND (attrs_capture NOT IN (1, 2)
                 OR (EXISTS (SELECT 1 FROM LiveEntries WHERE entry_id = e.entry_id)
                     AND NOT EXISTS (SELECT 1 FROM AttributeSets WHERE set_id = e.attrs_id)))))",
        params![
            REFUSED | UNSTABLE | ACL_KIND,
            UNSTABLE | ACL_KIND,
            CAPABILITY,
            LIMIT
        ],
        |row| row.get(0),
    )?;
    ensure!(!invalid, "Invalid entry attribute or link group metadata");
    // The history checker proves that an interval cannot span completed
    // versions of different systems. Seek to its first kept version, which
    // can be later than first_version when history was pruned.
    let wrong_system: bool = conn.query_one(
        "SELECT EXISTS (
             SELECT 1 FROM Entries AS e LEFT JOIN Ends USING (entry_id)
             WHERE attrs_system IS NOT NULL AND attrs_system != (
                 SELECT CASE system WHEN 'linux' THEN 1 WHEN 'macos' THEN 2 WHEN 'freebsd' THEN 3 END
                 FROM Versions INDEXED BY idx_versions_kept
                 WHERE completed_at IS NOT NULL AND version_id >= e.first_version
                   AND version_id <= coalesce(Ends.last_version, 9223372036854775807)
                 ORDER BY version_id LIMIT 1
             )
         )",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !wrong_system,
        "Entry attribute capture system disagrees with its version"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite::SqliteCatalog;
    use crate::utils::attributes::{ABSENT, COMPLETE};

    #[test]
    fn format_one_attribute_bytes_and_indirect_index() -> Result<()> {
        // Two type-1 items, one inline and one 65,537-byte value.
        let data = b"\0\0\0\x02\x01\0\0\0\x06\0\0\0\0\0\0\0\x01user.ax\x01\0\0\0\x06\0\0\0\0\0\x01\0\x01user.b";
        let items = catalog::read(data)?;
        let [inline, indirect] = items.as_slice() else {
            anyhow::bail!("expected two attribute items");
        };
        assert_eq!(inline.value, Some(b"x".as_slice()));
        assert_eq!(
            (indirect.name, indirect.size, indirect.value),
            (b"user.b".as_slice(), 65_537, None)
        );
        assert_eq!(catalog::write(&items)?, data);
        let identity = [0x5a; 32];
        let binding = Binding {
            item: 1,
            content: 7,
            identity: ContentId::One(crate::utils::chunk::ChunkHash::from_bytes(identity)),
        };
        let mut preimage = data.to_vec();
        preimage.extend([0, 0, 0, 1, 1]);
        preimage.extend(identity);
        assert_eq!(set_hash(data, &[binding])?, blake3::hash(&preimage));
        Ok(())
    }

    #[test]
    fn catalog_checker_rejects_a_hashed_but_truncated_set() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("t.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        let db = catalog.pool.get()?;
        let data = b"\x01\x01\x01\x06\x01\0\0\0user.xa";
        let (data, refs) = prepare_set(data, |_| anyhow::bail!("Unexpected indirect value"))?;
        let id = intern(&db, &data, &refs)?;
        assert_eq!(intern(&db, &data, &refs)?, id);
        check(&db)?;
        let truncated = b"\x01\x01\x01\x06\x01\0\0\0user.x";
        db.execute(
            "UPDATE AttributeSets SET hash = ?1, data = ?2",
            params![blake3::hash(truncated).as_bytes(), truncated],
        )?;
        assert!(check(&db).is_err());
        Ok(())
    }

    #[test]
    fn attribute_set_must_agree_with_the_metadata_states_of_live_entries() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        let data = b"             user.xa";
        let set = intern(&db, data, &[])?;
        db.execute_batch(
            "INSERT INTO Paths (path) VALUES (x'2f');
             INSERT INTO Versions (started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 1, 'linux');",
        )?;
        db.execute(
            "INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                  mtime_sec, mtime_nsec, attrs_id, attrs_capture, attrs_system,
                                  access_acl, default_acl, attrs_state, acl_state)
             VALUES (1, x'61', 'dir', 1, 448, 1, 1, 0, 0, ?1, 1, 1, 1, 1, 1, 1)",
            [set],
        )?;
        db.execute("INSERT INTO Ends VALUES (1, 1)", [])?;
        let error = check(&db)
            .err()
            .context("Accepted a live entry with an absent ACL")?;
        assert!(
            error.to_string().contains("disagrees with its entries"),
            "{error:#}"
        );
        db.execute("DELETE FROM Versions WHERE version_id = 1", [])?;
        check(&db)?;
        Ok(())
    }

    #[test]
    fn attribute_capture_system_must_match_the_first_kept_version() -> Result<()> {
        for (version_system, capture_system, wrong_system) in
            [("linux", 1, 2), ("macos", 2, 3), ("freebsd", 3, 1)]
        {
            let temp = tempfile::tempdir()?;
            let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
            let db = catalog.pool.get()?;
            let data = b"\0\0\0\x01\x01\0\0\0\x06\0\0\0\0\0\0\0\x01user.xa";
            let id = intern(&db, data, &[])?;
            db.execute_batch(
                "INSERT INTO Paths (path_id, path) VALUES (1, x'2f');
                 INSERT INTO Versions (version_id, started_at, system, created_gen, needs_gen) VALUES (2, 0, 'linux', 1, 1);",
            )?;
            db.execute(
                "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, system, created_gen, needs_gen)
                 VALUES (3, 0, 0, 0, ?1, 1, 1)",
                [version_system],
            )?;
            db.execute(
                "INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                      mtime_sec, mtime_nsec, state, attrs_id, attrs_capture,
                                      attrs_system, access_acl, default_acl, attrs_state)
                 VALUES (1, x'61', 'dir', 1, 448, 1, 1, 0, 0, 0, ?1, 1, ?2, 1, 1, 1)",
                params![id, capture_system],
            )?;
            check(&db)?;
            db.execute("UPDATE Entries SET attrs_system = ?1", [wrong_system])?;
            let error = check(&db)
                .err()
                .context("Admitted a mismatched capture system")?;
            assert!(
                format!("{error:#}").contains("capture system disagrees"),
                "{version_system}: {error:#}"
            );
        }
        Ok(())
    }

    #[test]
    fn entry_acl_must_match_its_mode_and_platform() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        let mut data = b"\x01\x01\x02\0\x1c\0\0\0\x02\0\0\0".to_vec();
        for (tag, perm) in [(1_u16, 6_u16), (4, 4), (32, 0)] {
            data.extend(tag.to_le_bytes());
            data.extend(perm.to_le_bytes());
            data.extend(u32::MAX.to_le_bytes());
        }
        let (data, refs) = prepare_set(&data, |_| anyhow::bail!("Unexpected indirect value"))?;
        let id = intern(&db, &data, &refs)?;
        db.execute("INSERT INTO Paths (path_id,path) VALUES (1,x'2f')", [])?;
        db.execute(
            "INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 'linux')",
            [],
        )?;
        db.execute(
            "INSERT INTO Entries (path_id,name,kind,first_version,mode,uid,gid,mtime_sec,mtime_nsec,
                                  state,attrs_id,attrs_capture,attrs_system,access_acl,default_acl,acl_state)
             VALUES (1,x'61','dir',1,416,1,1,0,0,0,?1,1,1,2,1,1)",
            [id],
        )?;
        let mut sets = Sets::default();
        let attrs = Metadata {
            id: Some(id),
            state: COMPLETE,
            access: RECORDED,
            default: ABSENT,
            missing: 0,
            system: Some(1),
            attrs_state: State::Absent as u8,
            acl_state: State::Present as u8,
        };
        attrs.write(&db, 1, &mut sets)?;
        let wrong = db.unchecked_transaction()?;
        wrong.execute(
            "UPDATE Entries SET mode = 448, access_acl = 1 WHERE entry_id = 1",
            [],
        )?;
        assert!(attrs.write(&wrong, 1, &mut sets).is_err());
        assert_eq!(
            wrong.query_row(
                "SELECT access_acl FROM Entries WHERE entry_id = 1",
                [],
                |row| row.get::<_, i64>(0)
            )?,
            ABSENT
        );
        wrong.rollback()?;
        check(&db)?;
        for mutation in [
            "attrs_system = 2",
            "attrs_missing = 1",
            "attrs_system = NULL",
            "default_acl = 3",
            // The plain state keeps the set legal under the table CHECK.
            "attrs_state = 1, acl_state = 0",
        ] {
            let save = db.unchecked_transaction()?;
            save.execute(&format!("UPDATE Entries SET {mutation}"), [])?;
            assert!(check(&save).is_err(), "{mutation}");
            save.rollback()?;
        }
        let original = set_bytes(&db, id)?;
        let mut unsupported = original.clone();
        // The catalog item header is intact. Change only the ACL payload version.
        let version = unsupported.get_mut(17).context("ACL version byte")?;
        assert_eq!(*version, 2);
        *version = 3;
        db.execute(
            "UPDATE AttributeSets SET hash = ?1, data = ?2",
            params![blake3::hash(&unsupported).as_bytes(), unsupported],
        )?;
        check(&db)?;
        assert_eq!(set_bytes(&db, id)?, unsupported);
        let malformed = b"\x01\x01\x02\0\0\0\0\0";
        db.execute(
            "UPDATE AttributeSets SET hash = ?1, data = ?2",
            params![blake3::hash(malformed).as_bytes(), malformed],
        )?;
        assert!(check(&db).is_err());
        Ok(())
    }

    #[test]
    fn a_default_acl_does_not_hide_that_the_access_acl_is_unknown() -> Result<()> {
        let temp = crate::engine::testing::TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        let mut acl = 2_u32.to_le_bytes().to_vec();
        for tag in [1_u16, 4, 32] {
            acl.extend(tag.to_le_bytes());
            acl.extend(0_u16.to_le_bytes());
            acl.extend(u32::MAX.to_le_bytes());
        }
        let data = catalog::write(&[catalog::Item {
            kind: encoding::POSIX_DEFAULT,
            name: b"",
            size: acl.len() as u64,
            value: Some(&acl),
        }])?;
        let id = intern(&db, &data, &[])?;
        db.execute_batch(
            "INSERT INTO Paths (path_id,path) VALUES (1,x'2f');
             INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 'linux');
             INSERT INTO Entries (path_id,name,kind,first_version,mode,uid,gid,mtime_sec,mtime_nsec)
             VALUES (1,x'61','dir',1,0,1,1,0,0);",
        )?;
        let attrs = Metadata {
            id: Some(id),
            state: COMPLETE,
            access: ABSENT,
            default: RECORDED,
            missing: 0,
            system: Some(1),
            attrs_state: State::Absent as u8,
            acl_state: State::Present as u8,
        };
        attrs.write(&db, 1, &mut Sets::default())?;
        check(&db)?;
        attrs
            .access_unconfirmed(&db, true)?
            .write(&db, 1, &mut Sets::default())?;
        assert_eq!(
            db.query_one(
                "SELECT attrs_id, acl_state, access_acl, default_acl FROM Entries",
                [],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)?]),
            )?,
            [id, State::Unreadable as i64, UNKNOWN, RECORDED]
        );
        check(&db)?;
        db.execute("UPDATE Entries SET acl_state = 1", [])?;
        assert!(check(&db).is_err(), "a lost ACL recorded as saved");
        Ok(())
    }

    #[test]
    fn an_acl_of_each_system_passes_the_check_with_its_own_system_only() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        db.execute("INSERT INTO Paths (path_id,path) VALUES (1,x'2f')", [])?;
        db.execute(
            "INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 'linux')",
            [],
        )?;
        // One entry for OWNER@, and no entry but the flag NO_INHERIT.
        let nfs4 = b"\0\0\0\x01\0\0\0\x01\0\0\0\0\0\0\0\x02\0\0\0\x06OWNER@\0\0";
        for (kind, value, systems) in [
            (encoding::NFS4_ACL, &nfs4[..], &[1, 3][..]),
            (encoding::MACOS_ACL, b"\0\x02\0\0\0\0\0\0", &[2]),
        ] {
            let mut data = vec![1, *systems.first().context("no system")?, kind, 0];
            data.extend(u32::try_from(value.len())?.to_le_bytes());
            data.extend(value);
            let (data, refs) = prepare_set(&data, |_| anyhow::bail!("Unexpected indirect value"))?;
            let id = intern(&db, &data, &refs)?;
            for system in 1..=3_u8 {
                db.execute("DELETE FROM Entries", [])?;
                db.execute(
                    "UPDATE Versions SET system = CASE ?1 WHEN 1 THEN 'linux' WHEN 2 THEN 'macos' ELSE 'freebsd' END",
                    [i64::from(system)],
                )?;
                db.execute(
                    "INSERT INTO Entries (path_id,name,kind,first_version,mode,uid,gid,mtime_sec,mtime_nsec,
                                          state,attrs_id,attrs_capture,attrs_system,access_acl,default_acl,acl_state)
                     VALUES (1,x'61','dir',1,448,1,1,0,0,0,?1,1,?2,2,1,1)",
                    [id, i64::from(system)],
                )?;
                assert_eq!(
                    check(&db).is_ok(),
                    systems.contains(&system),
                    "type {kind} on system {system}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn captured_attributes_or_acls_require_a_set() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        db.execute_batch(
            "INSERT INTO Paths (path_id,path) VALUES (1,x'2f');
             INSERT INTO Entries (path_id,name,kind,first_version,mode,uid,gid,mtime_sec,mtime_nsec,
                                  attrs_capture,attrs_system,access_acl,default_acl)
             VALUES (1,x'61','dir',1,416,1,1,0,0,1,1,1,1);",
        )?;
        check(&db)?;
        for state in ["attrs_state", "acl_state"] {
            let save = db.unchecked_transaction()?;
            save.execute(&format!("UPDATE Entries SET {state} = 1"), [])?;
            assert!(check(&save).is_err(), "missing set with {state} = 1");
            save.rollback()?;
        }
        Ok(())
    }

    #[test]
    fn only_live_entries_require_their_attribute_set_to_exist() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("t.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        super::super::packs::initialize_test_writer(&catalog)?;
        let db = Connection::open(&path)?;
        db.execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 'linux'), (2, 2, 2, 2, 'linux');
             INSERT INTO Paths (path) VALUES (x'2f');
             INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid, mtime_sec,
                                  mtime_nsec, attrs_id, attrs_state, attrs_capture, attrs_system, access_acl, default_acl)
             VALUES (1, x'66', 'dir', 1, 448, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1);
             INSERT INTO Ends VALUES (1, 1);",
        )?;
        let error = catalog
            .check()
            .err()
            .context("Live entry lost its attribute set")?;
        assert!(format!("{error:#}").contains("Invalid entry attribute"));
        db.execute(
            "UPDATE Versions SET completed_at = NULL WHERE version_id = 1",
            [],
        )?;
        catalog.check()?;
        Ok(())
    }

    #[test]
    fn a_shared_staged_set_does_not_need_its_bytes_again() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let conn = catalog.pool.get()?;
        let scratch = Connection::open_in_memory()?;
        scratch
            .execute_batch("CREATE TABLE AttributeSets (set_id INTEGER PRIMARY KEY, data BLOB);
                CREATE TABLE StagedAttributeContents(set_id INTEGER, item INTEGER, content_id INTEGER, identity BLOB);")?;
        let data = b"\x01\x01\x01\x06\x01\0\0\0user.xa";
        let (data, _) = prepare_set(data, |_| anyhow::bail!("Unexpected indirect value"))?;
        scratch.execute("INSERT INTO AttributeSets VALUES (42, ?1)", [&data])?;
        let mut sets = Sets::default();
        let staged = Metadata {
            id: Some(42),
            system: Some(1),
            state: COMPLETE,
            access: ABSENT,
            ..Metadata::default()
        };
        let file = sets.transfer(&conn, &scratch, staged)?;
        scratch.execute("DELETE FROM AttributeSets", [])?;
        let directory = sets.transfer(
            &conn,
            &scratch,
            Metadata {
                default: ABSENT,
                ..staged
            },
        )?;
        assert_eq!(file.id, directory.id);
        assert_eq!(directory.default, ABSENT);
        assert_eq!(
            set_bytes(&conn, file.id.context("missing catalog set")?)?,
            data
        );
        Ok(())
    }

    #[test]
    fn large_attribute_values_with_the_same_framing_keep_distinct_bindings() -> Result<()> {
        use crate::{
            db::sqlite::ManifestChunk,
            utils::{attributes::encoding::INLINE, chunk::ChunkHash},
        };

        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        let mut sets = Vec::new();
        for last in [1, 2] {
            let mut value = vec![0; INLINE];
            value.push(last);
            let hash = ChunkHash::of(&value, &[2; 32]);
            let identity = ContentId::One(hash);
            let size = u64::try_from(value.len())?;
            catalog.record_content(
                &identity,
                size,
                [Ok(ManifestChunk {
                    seq: 0,
                    offset: 0,
                    hash,
                    size,
                })],
            )?;
            let data = catalog::write(&[catalog::Item {
                kind: 1,
                name: b"user.large",
                size,
                value: None,
            }])?;
            let references = [Binding {
                item: 0,
                content: catalog.content_number(&identity)?,
                identity,
            }];
            let set = intern(&db, &data, &references)?;
            let stored =
                catalog.restore_attribute_set(set, *set_hash(&data, &references)?.as_bytes())?;
            assert_eq!(stored.data, data);
            assert_eq!(stored.bindings, [(0, identity)]);
            sets.push((set, references[0].content, data));
        }
        let [(first, _, first_data), (second, replacement, second_data)] = sets.as_slice() else {
            anyhow::bail!("Missing test sets");
        };
        assert_ne!(first, second);
        assert_eq!(first_data, second_data);
        check(&db)?;
        db.execute(
            "UPDATE AttributeContents SET content_id = ?1 WHERE set_id = ?2",
            params![replacement, first],
        )?;
        let error = check(&db)
            .err()
            .context("Accepted mismatched attribute bindings")?;
        assert!(format!("{error:#}").contains("Wrong attribute set hash"));
        Ok(())
    }
}
