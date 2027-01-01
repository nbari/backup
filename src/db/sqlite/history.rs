//! Version history and metadata shared by names and restore readers.

use super::{ScanChanges, SqliteCatalog, to_stored};
use crate::utils::{
    attributes::{INCOMPLETE, RECORDED, REFUSED, UNKNOWN},
    stat::Attributes,
};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::{
    collections::{HashMap, hash_map::Entry},
    ffi::CStr,
    time::SystemTime,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UnreadKind {
    #[default]
    Other = 0,
    Vanished = 1,
    Mount = 2,
}

impl UnreadKind {
    pub(super) fn from_row(row: &Row<'_>, index: usize) -> rusqlite::Result<Self> {
        match row.get::<_, u8>(index)? {
            0 => Ok(Self::Other),
            1 => Ok(Self::Vanished),
            2 => Ok(Self::Mount),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

/// Times and completeness of a completed version.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct VersionDetails {
    pub started_at: i64,
    pub scanned_at: i64,
    pub completed_at: i64,
    pub as_of: Option<i64>,
    pub label: Option<String>,
    pub pinned: bool,
    pub system: String,
    pub files_read: i64,
    pub files_carried: i64,
    pub files_unread: i64,
    pub files_torn: i64,
    pub meta_omitted: i64,
}

impl SqliteCatalog {
    pub(crate) fn version_details(&self, version: i64) -> Result<Option<VersionDetails>> {
        let conn = self.pool.get()?;
        version_details(&conn, version)
    }

    pub(crate) fn latest_details(&self) -> Result<Option<VersionDetails>> {
        let conn = self.pool.get()?;
        let latest = conn.query_row(
            "SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )?;
        latest
            .map(|version| version_details(&conn, version))
            .transpose()
            .map(Option::flatten)
    }
}

pub(super) fn version_details(conn: &Connection, version: i64) -> Result<Option<VersionDetails>> {
    Ok(conn
        .prepare_cached(
            "SELECT started_at, scanned_at, completed_at, as_of, label, pinned, system,
                files_read, files_carried, files_unread, files_torn, meta_omitted
         FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL",
        )?
        .query_row([version], |row| {
            Ok(VersionDetails {
                started_at: row.get(0)?,
                scanned_at: row.get(1)?,
                completed_at: row.get(2)?,
                as_of: row.get(3)?,
                label: row.get(4)?,
                pinned: row.get(5)?,
                system: row.get(6)?,
                files_read: row.get(7)?,
                files_carried: row.get(8)?,
                files_unread: row.get(9)?,
                files_torn: row.get(10)?,
                meta_omitted: row.get(11)?,
            })
        })
        .optional()?)
}

pub(crate) fn unix_seconds(now: SystemTime) -> i64 {
    crate::utils::stat::unix_time(now).0
}

pub(crate) struct ScanStart<'a> {
    pub started: i64,
    pub scanned: i64,
    pub system: &'a str,
    pub label: Option<&'a str>,
}

pub(crate) fn label(text: &str) -> Result<Option<&str>> {
    anyhow::ensure!(
        text.len() <= 200 && !text.chars().any(char::is_control),
        "A version label must be at most 200 bytes and contain no control characters"
    );
    Ok((!text.is_empty()).then_some(text))
}

#[derive(Debug)]
pub enum VersionRequest {
    Latest,
    Number(i64),
    Label(String),
}

impl From<Option<i64>> for VersionRequest {
    fn from(number: Option<i64>) -> Self {
        number.map_or(Self::Latest, Self::Number)
    }
}

pub(crate) const LABEL_LIMIT: usize = 20;

pub(crate) fn unknown_label(wanted: &str, labels: impl Iterator<Item = String>) -> anyhow::Error {
    use crate::utils::format::escaped_text;
    let known = labels
        .take(LABEL_LIMIT)
        .map(|label| format!("\"{}\"", escaped_text(&label)))
        .collect::<Vec<_>>();
    let list = if known.is_empty() {
        "none".to_owned()
    } else {
        known.join(", ")
    };
    anyhow::anyhow!(
        "Unknown version label \"{}\". Known labels (newest first, up to {LABEL_LIMIT}): {list}",
        escaped_text(wanted)
    )
}

impl VersionRequest {
    pub(super) fn resolve(&self, db: &Connection, name: &str) -> Result<Option<i64>> {
        let text = match self {
            Self::Label(text) => text,
            Self::Number(id) => return super::completed_version_in(db, name, *id).map(Some),
            Self::Latest => {
                return Ok(db.query_one(
                    "SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL",
                    [],
                    |r| r.get(0),
                )?);
            }
        };
        let found = db
            .query_one(
                "SELECT version_id FROM Versions WHERE completed_at IS NOT NULL AND label=?",
                [text],
                |r| r.get(0),
            )
            .optional()?;
        if found.is_some() {
            return Ok(found);
        }
        let labels = db
            .prepare(
                "SELECT label FROM Versions WHERE completed_at IS NOT NULL AND label IS NOT NULL
             ORDER BY version_id DESC LIMIT ?",
            )?
            .query_map([i64::try_from(LABEL_LIMIT)?], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Err(unknown_label(text, labels.into_iter()))
    }
}

#[derive(Clone, Debug)]
pub enum VersionEdit {
    Label(i64, String),
    Pin(i64, bool),
}

pub(super) fn edit_versions(conn: &Connection, edits: &[VersionEdit]) -> Result<()> {
    for edit in edits {
        let (id, field, value) = match edit {
            VersionEdit::Label(id, text) => (
                *id,
                "label",
                rusqlite::types::Value::from(label(text)?.map(str::to_owned)),
            ),
            VersionEdit::Pin(id, pinned) => (
                *id,
                "pinned",
                rusqlite::types::Value::Integer(i64::from(*pinned)),
            ),
        };
        super::completed_version_in(conn, "working catalog", id)?;
        let changed = conn
            .prepare_cached(&format!(
                "UPDATE Versions SET {field} = ?2, needs_gen = max(needs_gen, ?3)
             WHERE version_id = ?1 AND {field} IS NOT ?2",
            ))?
            .execute(params![id, value, super::next_generation(conn)?])?;
        if changed != 0 {
            conn.prepare_cached(
                "UPDATE HeldVersions SET seal_gen = max(seal_gen, (SELECT needs_gen FROM Versions WHERE version_id = ?1))
                 WHERE version_id = ?1",
            )?.execute([id])?;
        }
    }
    Ok(())
}

impl SqliteCatalog {
    pub(crate) fn selected_version(
        &self,
        name: &str,
        version: &VersionRequest,
    ) -> Result<Option<i64>> {
        version.resolve(&*self.pool.get()?, name)
    }

    pub(crate) fn check_new_label(&self, label: Option<&str>) -> Result<()> {
        if let Some(label) = label.map(self::label).transpose()?.flatten() {
            let taken: bool = self.pool.get()?.query_one(
                "SELECT EXISTS (SELECT 1 FROM Versions WHERE label = ?1)",
                [label],
                |row| row.get(0),
            )?;
            anyhow::ensure!(!taken, "Another version already uses that label");
        }
        Ok(())
    }
}

pub(super) fn start(
    conn: &Connection,
    started: i64,
    scanned: Option<i64>,
    system: &str,
    label: Option<&str>,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO Versions (started_at, scanned_at, system, created_gen, needs_gen, label)
         VALUES (?1, max(?1, ?2), ?3, ?5, ?5, ?4)",
        params![
            started,
            scanned,
            system,
            label.map(self::label).transpose()?.flatten(),
            super::next_generation(conn)?
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub(super) fn same_system(conn: &Connection, version: i64) -> Result<bool> {
    let system: String = conn.query_row(
        "SELECT system FROM Versions WHERE version_id = ?1",
        [version],
        |row| row.get(0),
    )?;
    Ok(conn.query_row(
        "SELECT coalesce((
             SELECT system = ?1 FROM Versions WHERE completed_at IS NOT NULL
             ORDER BY version_id DESC LIMIT 1
         ), 1)",
        [system],
        |row| row.get(0),
    )?)
}

pub(super) fn complete(
    conn: &Connection,
    version: i64,
    read: usize,
    changes: &ScanChanges,
) -> Result<i64> {
    Ok(conn.query_row(
        "UPDATE Versions SET scanned_at = coalesce(scanned_at, max(unixepoch(), started_at)),
             completed_at = max(unixepoch(), coalesce(scanned_at, started_at)),
             files_read = ?2, files_carried = ?3,
             files_unread = (SELECT count(*) FROM UnreadRoots WHERE version_id = ?1),
             files_torn = ?4, meta_omitted = ?5
         WHERE version_id = ?1 RETURNING completed_at",
        params![
            version,
            i64::try_from(read)?,
            i64::try_from(changes.carried)?,
            i64::try_from(changes.torn_paths.len())?,
            i64::try_from(changes.meta_omitted)?,
        ],
        |row| row.get(0),
    )?)
}

/// Carry `entry` to `version` as it was backed up last.
///
/// Attributes and ACLs mean nothing on another system, so there the entry has
/// none. Those that were recorded, or lost before, are lost, not unseen: the
/// group bits of a mode with an access ACL are its mask, and a restore that
/// takes the entry for one that nobody looked at gives them to the group. What
/// was observed absent stays so beside a loss. Without a loss the entry is one
/// that nobody looked at on its new system.
pub(super) fn carry_entry(
    conn: &Connection,
    version: i64,
    entry: i64,
    same_system: bool,
) -> Result<()> {
    conn.prepare_cached("INSERT INTO Ends (entry_id, last_version) VALUES (?1, ?2 - 1)")?
        .execute(params![entry, version])?;
    conn.prepare_cached(
        "INSERT INTO Entries (
             path_id, name, kind, content_id, size, target, rdev_major, rdev_minor,
             first_version, mode, uid, gid, user_name_id, group_name_id, mtime_sec, mtime_nsec,
             btime_sec, btime_nsec, flags, state, link_group, attrs_id,
             attrs_state, acl_state, flags_state,
             attrs_capture, access_acl, default_acl, attrs_missing, attrs_system
         )
         SELECT path_id, name, kind, content_id, size, target, rdev_major, rdev_minor,
                ?1, mode, uid, gid, user_name_id, group_name_id, mtime_sec, mtime_nsec,
                btime_sec, btime_nsec, CASE WHEN ?3 THEN flags END,
                CASE WHEN state IN (1, 3) THEN 3 ELSE 2 END, link_group,
                CASE WHEN ?3 THEN attrs_id END,
                CASE WHEN ?3 THEN attrs_state WHEN NOT lost THEN 4
                     WHEN attrs_state IN (1, 3) THEN 3 ELSE attrs_state END,
                CASE WHEN ?3 THEN acl_state WHEN NOT lost THEN 4
                     WHEN acl_lost THEN 3 ELSE acl_state END,
                CASE WHEN ?3 THEN flags_state ELSE 4 END,
                CASE WHEN ?3 THEN attrs_capture WHEN lost THEN ?4 ELSE 0 END,
                CASE WHEN ?3 THEN access_acl WHEN NOT lost THEN 0
                     WHEN access_acl >= ?5 THEN ?6 ELSE access_acl END,
                CASE WHEN ?3 THEN default_acl WHEN NOT lost THEN 0
                     WHEN default_acl >= ?5 THEN ?6 ELSE default_acl END,
                CASE WHEN ?3 THEN attrs_missing WHEN lost THEN ?7 ELSE 0 END,
                CASE WHEN ?3 THEN attrs_system WHEN lost THEN (
                    SELECT CASE system WHEN 'linux' THEN 1 WHEN 'macos' THEN 2 WHEN 'freebsd' THEN 3 END
                    FROM Versions WHERE version_id = ?1) END
         FROM (SELECT *, attrs_state IN (1, 3) OR acl_lost AS lost
               FROM (SELECT *, acl_state IN (1, 3) OR max(access_acl, default_acl) >= ?5 AS acl_lost
                     FROM Entries WHERE entry_id = ?2))",
    )?
    .execute(params![
        version,
        entry,
        same_system,
        INCOMPLETE,
        RECORDED,
        UNKNOWN,
        // The one reason that holds for any loss on any system, and the one
        // that a rebuilt catalog has.
        REFUSED
    ])?;
    // Retain the last observation on this system. A changed signature or an
    // already racy file still needs a read. Cross-system carries require a
    // fresh observation even if the next scan reports the same signature.
    conn.prepare_cached(
        "INSERT INTO StatCache
         SELECT ?1, size, mtime_ns, ctime_ns, ino, dev, nlink, racy OR NOT ?3, weak, attrs_seen AND ?3
         FROM StatCache WHERE entry_id = ?2",
    )?
    .execute(params![conn.last_insert_rowid(), entry, same_system])?;
    conn.prepare_cached("DELETE FROM StatCache WHERE entry_id = ?1")?
        .execute([entry])?;
    Ok(())
}

pub(super) type NameIds = (Option<i64>, Option<i64>);

#[derive(Default)]
pub(super) struct Owners {
    users: HashMap<u32, Account>,
    groups: HashMap<u32, Account>,
}

impl Owners {
    pub(super) fn ids(
        &mut self,
        conn: &Connection,
        attrs: Attributes,
        active: Option<&super::Active>,
    ) -> Result<NameIds> {
        let user = intern(conn, self.users.entry(attrs.uid), Kind::User)?;
        let group = intern(conn, self.groups.entry(attrs.gid), Kind::Group)?;
        Ok((
            user.or_else(|| {
                active
                    .filter(|entry| entry.attributes.uid == attrs.uid)
                    .and_then(|entry| entry.names.0)
            }),
            group.or_else(|| {
                active
                    .filter(|entry| entry.attributes.gid == attrs.gid)
                    .and_then(|entry| entry.names.1)
            }),
        ))
    }

    pub(super) fn write(
        conn: &Connection,
        entry: i64,
        attrs: Attributes,
        (user, group): NameIds,
    ) -> Result<()> {
        let (seconds, nanoseconds) = attrs.birth_time.unzip();
        conn.prepare_cached(
            "UPDATE Entries SET user_name_id = ?1, group_name_id = ?2, btime_sec = ?3,
             btime_nsec = ?4, flags = nullif(?5, 0),
             flags_state = ?6 WHERE entry_id = ?7",
        )?
        .execute(params![
            user,
            group,
            seconds,
            nanoseconds,
            attrs.flags.bits().map(to_stored),
            crate::utils::attributes::State::of_flags(attrs.flags) as u8,
            entry
        ])?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Kind {
    User,
    Group,
}

#[derive(Clone, Copy)]
enum Account {
    Name(i64),
    Absent,
    Failed,
}

impl Account {
    fn or_else(self, fallback: impl FnOnce() -> Option<i64>) -> Option<i64> {
        match self {
            Self::Name(id) => Some(id),
            Self::Absent => None,
            Self::Failed => fallback(),
        }
    }
}

fn intern(conn: &Connection, id: Entry<'_, u32, Account>, kind: Kind) -> Result<Account> {
    let slot = match id {
        Entry::Occupied(slot) => return Ok(*slot.get()),
        Entry::Vacant(slot) => slot,
    };
    let name = match account_name(*slot.key(), kind) {
        Ok(Some(name)) => name,
        Ok(None) => return Ok(*slot.insert(Account::Absent)),
        Err(_) => return Ok(*slot.insert(Account::Failed)),
    };
    let kind = match kind {
        Kind::User => "user",
        Kind::Group => "group",
    };
    let found = conn
        .prepare_cached("SELECT name_id FROM Names WHERE kind = ?1 AND name = ?2")?
        .query_row(params![kind, name], |row| row.get(0))
        .optional()?;
    let id = if let Some(found) = found {
        found
    } else {
        conn.prepare_cached("INSERT INTO Names (kind, name) VALUES (?1, ?2)")?
            .execute(params![kind, name])?;
        conn.last_insert_rowid()
    };
    Ok(*slot.insert(Account::Name(id)))
}

#[cfg(test)]
std::thread_local! {
    static ACCOUNT_LOOKUP_ERROR: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

fn account_name(id: u32, kind: Kind) -> std::io::Result<Option<Vec<u8>>> {
    #[cfg(test)]
    if let Some(code) = ACCOUNT_LOOKUP_ERROR.get() {
        return Err(std::io::Error::from_raw_os_error(code));
    }
    let mut text = vec![0_u8; 1024];
    loop {
        let mut found = std::ptr::null_mut();
        // The reentrant lookups write into the supplied record and buffer.
        // Read the name while that buffer still lives, only on success.
        let (code, name) = unsafe {
            let buffer = text.as_mut_ptr().cast();
            match kind {
                Kind::User => {
                    let mut record = std::mem::zeroed::<libc::passwd>();
                    let code =
                        libc::getpwuid_r(id, &raw mut record, buffer, text.len(), &raw mut found);
                    let name = if code == 0 && !found.is_null() {
                        Some(CStr::from_ptr(record.pw_name).to_bytes().to_vec())
                    } else {
                        None
                    };
                    (code, name)
                }
                Kind::Group => {
                    let mut record = std::mem::zeroed::<libc::group>();
                    let mut found = std::ptr::null_mut();
                    let code =
                        libc::getgrgid_r(id, &raw mut record, buffer, text.len(), &raw mut found);
                    let name = if code == 0 && !found.is_null() {
                        Some(CStr::from_ptr(record.gr_name).to_bytes().to_vec())
                    } else {
                        None
                    };
                    (code, name)
                }
            }
        };
        if code == 0 {
            return Ok(name.filter(|name| !name.is_empty()));
        }
        if code != libc::ERANGE || text.len() >= 1024 * 1024 {
            return Err(std::io::Error::from_raw_os_error(code));
        }
        text.resize(text.len() * 2, 0);
    }
}

pub(super) fn birth_time(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<(i64, u32)>> {
    Ok(row.get::<_, Option<i64>>(index)?.zip(row.get(index + 1)?))
}

// A zero native mask is an observation of absence. A NULL mask with
// an omitted state carries no observation.
pub(super) fn flags(
    row: &Row<'_>,
    index: usize,
) -> rusqlite::Result<crate::utils::file_flags::Observation> {
    flags_in(row, index, index + 1)
}

pub(super) fn flags_in(
    row: &Row<'_>,
    index: usize,
    state: usize,
) -> rusqlite::Result<crate::utils::file_flags::Observation> {
    use crate::utils::file_flags::Observation;
    Ok(match row.get::<_, u8>(state)? {
        0 => Observation::Known(0),
        1 => Observation::Known(super::from_stored(row.get(index)?)),
        2 => Observation::Unsupported,
        3 => Observation::Unreadable,
        _ => Observation::Omitted,
    })
}

#[cfg(test)]
mod tests;
