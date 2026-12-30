//! Intern a checked set and keep only its identity in entry history.

use crate::utils::attributes::{
    ACL_KIND, CAPABILITY, INCOMPLETE, LIMIT, RECORDED, REFUSED, SYSTEM, State, UNKNOWN, UNSTABLE,
    encoding,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::collections::{HashMap, hash_map::Entry};

pub(super) const SCHEMA: &str = "
    CREATE TABLE AttributeSets (
        set_id INTEGER PRIMARY KEY,
        hash BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
        data BLOB NOT NULL
    ) STRICT;
    ALTER TABLE Entries ADD COLUMN attrs_capture INTEGER NOT NULL DEFAULT 0 CHECK (attrs_capture BETWEEN 0 AND 2);
    ALTER TABLE Entries ADD COLUMN access_acl INTEGER NOT NULL DEFAULT 0 CHECK (access_acl BETWEEN 0 AND 3);
    ALTER TABLE Entries ADD COLUMN default_acl INTEGER NOT NULL DEFAULT 0 CHECK (default_acl BETWEEN 0 AND 3);
    ALTER TABLE Entries ADD COLUMN attrs_missing INTEGER NOT NULL DEFAULT 0 CHECK (attrs_missing BETWEEN 0 AND 63);
    ALTER TABLE Entries ADD COLUMN attrs_system INTEGER CHECK (attrs_system BETWEEN 1 AND 3);
    ALTER TABLE StatCache ADD COLUMN attrs_seen INTEGER NOT NULL DEFAULT 0 CHECK (attrs_seen IN (0, 1));
    CREATE INDEX idx_entries_attrs ON Entries(attrs_id) WHERE attrs_id IS NOT NULL;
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
            let data = set_bytes(conn, self.id.context("Recorded access ACL has no set")?)?;
            self.id = encoding::without_access(&data)?
                .map(|data| intern(conn, &data))
                .transpose()?;
        }
        self.access = UNKNOWN;
        self.acl_state = if self.default == RECORDED {
            State::Present
        } else {
            State::Unreadable
        } as u8;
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
                expected == Some(mode),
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
                    let catalog_id = intern(conn, &data)?;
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
}

impl ObservedSet {
    fn read(data: &[u8]) -> Result<Self> {
        let (_, access, _) = encoding::check(data)?;
        Ok(Self { access })
    }
}

fn set_bytes(conn: &Connection, id: i64) -> Result<Vec<u8>> {
    Ok(conn.prepare_cached(
        "SELECT CASE WHEN length(data) <= ?2 THEN data END FROM AttributeSets WHERE set_id = ?1",
    )?.query_row(params![id, i64::try_from(encoding::MAX_ENCODED)?], |row| row.get(0))?)
}

pub(super) fn intern(conn: &Connection, data: &[u8]) -> Result<i64> {
    let hash = blake3::hash(data);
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
    Ok(conn.last_insert_rowid())
}

pub(super) fn check(conn: &Connection) -> Result<()> {
    let mut sets = conn.prepare(
        "SELECT set_id, CASE WHEN length(hash) = 32 THEN hash END,
                CASE WHEN length(data) <= ?1 THEN data END
         FROM AttributeSets ORDER BY set_id",
    )?;
    let mut rows = sets.query([i64::try_from(encoding::MAX_ENCODED)?])?;
    let mut users = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM Entries WHERE attrs_id = ?1
            AND ((access_acl = 2) != (?2 IS NOT NULL) OR (default_acl = 2) != ?3
                 OR attrs_system IS NOT ?4 OR (?2 IS NOT NULL AND (mode & 511) != ?2)))",
    )?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let hash = row.get_ref(1)?.as_blob()?;
        let data = row.get_ref(2)?.as_blob()?;
        let (system, access, default) = encoding::check(data)?;
        ensure!(
            blake3::hash(data).as_bytes() == hash,
            "Attribute set {id} has the wrong hash"
        );
        let invalid: bool =
            users.query_row(params![id, access, default, system], |row| row.get(0))?;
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
             OR (attrs_system != 1 AND (access_acl = 2 OR default_acl = 2))
             OR (attrs_id IS NULL AND (attrs_state = 1 OR acl_state = 1))
             OR (acl_state != 1 AND (access_acl = 2 OR default_acl = 2))
             OR (attrs_id IS NOT NULL AND (attrs_capture NOT IN (1, 2)
                 OR NOT EXISTS (SELECT 1 FROM AttributeSets WHERE set_id = e.attrs_id))))",
        params![
            REFUSED | UNSTABLE | ACL_KIND,
            UNSTABLE | ACL_KIND,
            CAPABILITY,
            LIMIT
        ],
        |row| row.get(0),
    )?;
    ensure!(!invalid, "Invalid entry attribute or link group metadata");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite::SqliteCatalog;
    use crate::utils::attributes::{ABSENT, COMPLETE};

    #[test]
    fn catalog_checker_rejects_a_hashed_but_truncated_set() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("t.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        let db = catalog.pool.get()?;
        let data = b"\x01\x01\x06\x01\0\0\0user.xa";
        let id = intern(&db, data)?;
        assert_eq!(intern(&db, data)?, id);
        check(&db)?;
        let truncated = b"\x01\x01\x06\x01\0\0\0user.x";
        db.execute(
            "UPDATE AttributeSets SET hash = ?1, data = ?2",
            params![blake3::hash(truncated).as_bytes(), truncated],
        )?;
        assert!(check(&db).is_err());
        Ok(())
    }

    #[test]
    fn entry_acl_must_match_its_mode_and_platform() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        let mut data = b"\x01\x01\x17\x1c\0\0\0system.posix_acl_access\x02\0\0\0".to_vec();
        for (tag, perm) in [(1_u16, 6_u16), (4, 4), (32, 0)] {
            data.extend(tag.to_le_bytes());
            data.extend(perm.to_le_bytes());
            data.extend(u32::MAX.to_le_bytes());
        }
        let id = intern(&db, &data)?;
        db.execute("INSERT INTO Paths (path_id,path) VALUES (1,x'2f')", [])?;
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
            "mode = 448",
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
        let malformed = b"\x01\x01\x17\0\0\0\0system.posix_acl_access";
        db.execute(
            "UPDATE AttributeSets SET hash = ?1, data = ?2",
            params![blake3::hash(malformed).as_bytes(), malformed],
        )?;
        assert!(check(&db).is_err());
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
    fn a_shared_staged_set_does_not_need_its_bytes_again() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let conn = catalog.pool.get()?;
        let scratch = Connection::open_in_memory()?;
        scratch
            .execute_batch("CREATE TABLE AttributeSets (set_id INTEGER PRIMARY KEY, data BLOB);")?;
        let data = b"\x01\x01\x06\x01\0\0\0user.xa";
        scratch.execute("INSERT INTO AttributeSets VALUES (42, ?1)", [data])?;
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
}
