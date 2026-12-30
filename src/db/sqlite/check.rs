//! Check catalog invariants that span rows.

use super::{SqliteCatalog, public_key_in};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, Rows, params};

#[cfg(not(test))]
const PAGE: i64 = 4096;
#[cfg(test)]
const PAGE: i64 = 2;

impl SqliteCatalog {
    /// Check one committed view of the catalog without taking the backup lock.
    pub(crate) fn check(&self) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        catalog(&tx)
    }
}

pub(super) fn catalog(conn: &Connection) -> Result<()> {
    check(conn).context("Catalog check failed")
}

fn check(conn: &Connection) -> Result<()> {
    check_history(conn)?;
    super::attributes::check(conn)?;
    check_recipients(conn)?;
    check_packs(conn)?;
    check_history_rows(conn)?;
    check_resolved_paths(conn)?;
    check_link_groups(conn)?;
    let started = std::time::Instant::now();
    let mut structure = conn.prepare("PRAGMA quick_check(1)")?;
    let checked: String = structure.query_row([], |row| row.get(0))?;
    ensure!(checked == "ok", "{checked}");
    tracing::debug!("Checked catalog structure in {:?}", started.elapsed());
    let started = std::time::Instant::now();
    let mut foreign_keys = conn.prepare("PRAGMA foreign_key_check")?;
    let mut broken = foreign_keys.query([])?;
    if let Some(row) = broken.next()? {
        let table: String = row.get(0)?;
        let parent: String = row.get(2)?;
        anyhow::bail!("A {table} reference to {parent} is missing");
    }
    tracing::debug!("Checked catalog foreign keys in {:?}", started.elapsed());
    Ok(())
}

use super::recipients::MAX_RECIPIENTS;
/// How many recipients there are, and how many have no slot. At most a
/// few rows, read whole.
pub(super) const RECIPIENT_COUNTS: &str =
    "SELECT count(*), count(*) FILTER (WHERE slot IS NULL) FROM Recipients";
/// The recipient without a slot.
pub(super) const FOUNDING_RECIPIENT: &str =
    "SELECT public_key, state FROM Recipients WHERE slot IS NULL";
/// The first live key in a range that is retired with encodings, or that
/// lacks a wrap for an active recipient.
pub(super) const INVALID_KEY: &str = "SELECT k.key_id, k.retired FROM Keys AS k
    WHERE k.key_id BETWEEN ?1 AND ?2
      AND CASE WHEN k.retired = 1 THEN EXISTS (
          SELECT 1 FROM Encodings AS e WHERE e.key_id = k.key_id
      ) ELSE EXISTS (
          SELECT 1 FROM Recipients AS r
          WHERE r.state = 'active' AND NOT EXISTS (
              SELECT 1 FROM KeyWraps AS w
              WHERE w.key_id = k.key_id AND w.recipient_id = r.recipient_id
          )
      ) END
    ORDER BY k.key_id LIMIT 1";

/// One recipient has no slot: the founding one, whose key is the backup's
/// public key, and which is active. Every other has its slot, and there are
/// at most 16.
fn check_recipients(conn: &Connection) -> Result<()> {
    let (count, without_slot): (i64, i64) =
        conn.query_row(RECIPIENT_COUNTS, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    ensure!(
        usize::try_from(count)? <= MAX_RECIPIENTS,
        "The catalog has {count} recipients, more than {MAX_RECIPIENTS}"
    );
    ensure!(
        without_slot == 1,
        "{without_slot} recipients have no slot: only the founding one has none"
    );
    let (key, state): (Vec<u8>, String) =
        conn.query_row(FOUNDING_RECIPIENT, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    ensure!(
        key.as_slice() == public_key_in(conn)?.as_bytes().as_slice(),
        "The recipient without a slot is not the backup's public key"
    );
    ensure!(
        state == "active",
        "The founding recipient is {state}, not active"
    );
    Ok(())
}

fn check_history(conn: &Connection) -> Result<()> {
    let mut systems = conn.prepare(
        "SELECT version_id, system FROM Versions WHERE completed_at IS NOT NULL ORDER BY version_id",
    )?;
    let mut systems = systems.query([])?;
    let mut transitions = Vec::new();
    let (mut previous, mut system) = (0, String::new());
    while let Some(row) = systems.next()? {
        let version = row.get(0)?;
        let current = row.get_ref(1)?.as_str()?;
        if previous != 0 && current != system {
            transitions.push((previous, version));
        }
        if current != system {
            current.clone_into(&mut system);
        }
        previous = version;
    }

    let mut stmt = conn.prepare(
        "SELECT path_id, name, first_version, Ends.last_version
         FROM Entries INDEXED BY sqlite_autoindex_Entries_1
         LEFT JOIN Ends USING (entry_id)
         ORDER BY path_id, name, first_version",
    )?;
    let mut rows = stmt.query([])?;
    let (mut path, mut name, mut first, mut last) = (0, Vec::new(), 0, None);
    while let Some(row) = rows.next()? {
        let next_path: i64 = row.get(0)?;
        let next_name = row.get_ref(1)?.as_blob()?;
        let next_first: i64 = row.get(2)?;
        let next_last: Option<i64> = row.get(3)?;
        ensure!(
            path != next_path || name != next_name || last.is_some_and(|end| end < next_first),
            "Entries for path ID {path} have overlapping version intervals starting at {first} and {next_first}"
        );
        let transition = transitions.partition_point(|&(before, _)| before < next_first);
        ensure!(
            transitions
                .get(transition)
                .is_none_or(|&(_, after)| { next_last.is_some_and(|end| end < after) }),
            "An entry spans catalogs scanned on different systems"
        );
        (path, first, last) = (next_path, next_first, next_last);
        name.clear();
        name.extend_from_slice(next_name);
    }
    Ok(())
}

/// Check the shared history relations in a committed catalog view. The
/// working schema also owns the active bit, stat cache and prune receipts.
fn check_history_rows(conn: &Connection) -> Result<()> {
    for (problem, query) in HISTORY_CHECKS {
        let invalid: bool = conn.query_row(query, [], |row| row.get(0))?;
        ensure!(!invalid, "{problem}");
    }
    let mut paths = conn.prepare(
        "SELECT path FROM Paths UNION ALL SELECT path FROM UnreadRoots
         UNION ALL SELECT path FROM MountPoints",
    )?;
    let mut paths = paths.query([])?;
    while let Some(row) = paths.next()? {
        let path = row.get_ref(0)?.as_blob()?;
        ensure!(
            path == b"/"
                || path
                    .strip_prefix(b"/")
                    .is_some_and(|tail| tail.split(|byte| *byte == b'/').all(valid_name)),
            "Invalid absolute byte path in catalog history"
        );
    }
    Ok(())
}

fn valid_name(bytes: &[u8]) -> bool {
    !bytes.is_empty() && !matches!(bytes, b"." | b"..") && !bytes.contains(&0)
}

const HISTORY_CHECKS: &[(&str, &str)] = &[
    (
        "Invalid entry state, name, size, metadata, or history boundary",
        "SELECT EXISTS (
            SELECT 1 FROM Entries AS e
            LEFT JOIN Ends AS x USING (entry_id)
            LEFT JOIN Contents AS c ON c.content_id = e.content_id
            LEFT JOIN Names AS u ON u.name_id = e.user_name_id
            LEFT JOIN Names AS g ON g.name_id = e.group_name_id
            WHERE e.entry_id <= 0 OR e.path_id <= 0 OR e.first_version <= 0
               OR e.content_id <= 0 OR e.link_group <= 0 OR e.attrs_id <= 0
               OR e.is_active != (x.entry_id IS NULL)
               OR x.last_version < e.first_version
               OR (e.kind = 'file' AND e.size IS NOT c.size)
               OR (e.user_name_id IS NOT NULL AND u.kind IS NOT 'user')
               OR (e.group_name_id IS NOT NULL AND g.kind IS NOT 'group')
               OR instr(e.name, x'00') != 0 OR instr(e.name, x'2F') != 0
               OR e.name IN (x'2E', x'2E2E')
        )",
    ),
    (
        "Invalid history identifier or missing version",
        "SELECT EXISTS (
            SELECT 1 FROM Versions WHERE version_id <= 0
              OR (completed_at IS NOT NULL AND scanned_at IS NULL)
            UNION ALL SELECT 1 FROM Paths WHERE path_id <= 0
            UNION ALL SELECT 1 FROM LinkGroups WHERE link_group <= 0 OR first_version <= 0
            UNION ALL SELECT 1 FROM Names WHERE name_id <= 0 OR length(name) = 0 OR instr(name, x'00') != 0
            UNION ALL SELECT 1 FROM PrunedVersions JOIN Versions USING (version_id)
            UNION ALL SELECT 1 FROM UnreadRoots AS r JOIN Versions USING (version_id)
              WHERE completed_at IS NULL
            UNION ALL SELECT 1 FROM MountPoints JOIN Versions USING (version_id)
              WHERE completed_at IS NULL
        )",
    ),
    (
        "A history sequence is below its highest allocated identifier",
        "SELECT EXISTS (SELECT 1 FROM (
            SELECT 'Versions' AS name, max(version_id) AS highwater FROM (
                SELECT max(version_id) AS version_id FROM Versions
                UNION ALL SELECT max(version_id) FROM PrunedVersions
            )
            UNION ALL SELECT 'Paths', max(path_id) FROM Paths
            UNION ALL SELECT 'Names', max(name_id) FROM Names
            UNION ALL SELECT 'LinkGroups', max(link_group) FROM LinkGroups
            UNION ALL SELECT 'Entries', max(entry_id) FROM Entries
        ) AS high LEFT JOIN sqlite_sequence AS seq ON seq.name = high.name
        WHERE coalesce(seq.seq, 0) < high.highwater)",
    ),

];

fn check_resolved_paths(conn: &Connection) -> Result<()> {
    let mut aliases = conn.prepare(
        "SELECT root.path_id, child.first_version, x.last_version, 0 AS own
         FROM Paths AS parent
         CROSS JOIN Entries AS child ON child.path_id = parent.path_id
         CROSS JOIN Paths AS root ON root.path = CAST(
              CASE WHEN parent.path = x'2F' THEN parent.path ELSE parent.path || x'2F' END
              || child.name AS BLOB)
         LEFT JOIN Ends AS x USING (entry_id)
         WHERE child.name != x'' AND EXISTS (
             SELECT 1 FROM Entries WHERE path_id = root.path_id AND name = x''
         )
         UNION ALL
         SELECT e.path_id, e.first_version, x.last_version, 1
         FROM Entries AS e LEFT JOIN Ends AS x USING (entry_id) WHERE e.name = x''
         ORDER BY 1, 2",
    )?;
    let mut rows = aliases.query([])?;
    let mut next_kept = conn.prepare(NEXT_KEPT)?;
    let (mut path, mut child_end, mut root_end) = (0, 0, 0);
    while let Some(row) = rows.next()? {
        let next_path: i64 = row.get(0)?;
        let first: i64 = row.get(1)?;
        let last = row.get::<_, Option<i64>>(2)?.unwrap_or(i64::MAX);
        let own: bool = row.get(3)?;
        if next_path != path {
            (path, child_end, root_end) = (next_path, 0, 0);
        }
        if let Some(kept) = next_kept.query_row([first], |row| row.get::<_, Option<i64>>(0))?
            && kept <= last
        {
            let (end, opposite) = if own {
                (&mut root_end, child_end)
            } else {
                (&mut child_end, root_end)
            };
            ensure!(
                kept > opposite,
                "Entries share a resolved path in a completed version"
            );
            *end = (*end).max(last);
        }
    }
    Ok(())
}

const NEXT_KEPT: &str = "SELECT min(version_id) FROM Versions
    WHERE completed_at IS NOT NULL AND version_id >= ?1";

fn check_link_groups(conn: &Connection) -> Result<()> {
    let mut groups = conn.prepare(
        "WITH mixed AS (
             SELECT link_group FROM Entries WHERE link_group IS NOT NULL GROUP BY link_group
             HAVING min(content_id) != max(content_id)
         )
         SELECT e.link_group, e.content_id, e.first_version, x.last_version
         FROM mixed
         CROSS JOIN Entries AS e ON e.link_group = mixed.link_group
         LEFT JOIN Ends AS x USING (entry_id)
         WHERE e.link_group IS NOT NULL
         ORDER BY e.link_group, e.first_version",
    )?;
    let mut rows = groups.query([])?;
    let mut next_kept = conn.prepare(NEXT_KEPT)?;
    let (mut group, mut content, mut end) = (0, 0, 0);
    while let Some(row) = rows.next()? {
        let first: i64 = row.get(2)?;
        let last = row.get::<_, Option<i64>>(3)?.unwrap_or(i64::MAX);
        let kept: Option<i64> = next_kept.query_row([first], |row| row.get(0))?;
        let Some(kept) = kept.filter(|&kept| kept <= last) else {
            continue;
        };
        let next_group: i64 = row.get(0)?;
        let next_content: i64 = row.get(1)?;
        if group == next_group && kept <= end {
            ensure!(
                content == next_content,
                "Hard-link entries disagree about the content of one file"
            );
            end = end.max(last);
        } else {
            (group, content, end) = (next_group, next_content, last);
        }
    }
    Ok(())
}

fn check_packs(conn: &Connection) -> Result<()> {
    pages(conn, "Contents", "content_id", |first, last| {
        let mut stmt = conn.prepare_cached(
            "SELECT f.content_id, f.size, f.chunks, cc.seq, cc.offset, c.size
             FROM Contents AS f
             LEFT JOIN ContentChunks AS cc ON cc.content_id = f.content_id
             LEFT JOIN Chunks AS c USING (chunk_id)
             WHERE f.content_id BETWEEN ?1 AND ?2
             ORDER BY f.content_id, cc.seq",
        )?;
        check_extents(stmt.query(params![first, last])?, "Content", 0)
    })?;
    pack_extents(conn)?;

    pages(conn, "Keys", "key_id", |first, last| {
        // Encodings keep their key live. Restore can only use keys that have
        // not been retired, and every live key needs a wrap for each active
        // recipient (the founding one among them). One being added or
        // removed is not owed one: a stopped edit still publishes.
        let invalid: Option<(i64, bool)> = conn
            .prepare_cached(INVALID_KEY)?
            .query_row(params![first, last], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        if let Some((id, retired)) = invalid {
            ensure!(!retired, "Retired key {id} still has encodings");
            anyhow::bail!("Live key {id} has no wrap for an active recipient");
        }
        Ok(())
    })?;
    Ok(())
}

pub(super) fn pack_extents(conn: &Connection) -> Result<()> {
    pages(conn, "Packs", "pack_id", |first, last| {
        let mut stmt = conn.prepare_cached(
            "SELECT p.pack_id, p.len, NULL, NULL, pe.offset, e.enc_len
             FROM Packs AS p
             LEFT JOIN PackEntries AS pe USING (pack_id)
             LEFT JOIN Encodings AS e USING (enc_id)
             WHERE p.pack_id BETWEEN ?1 AND ?2
             ORDER BY p.pack_id, pe.offset",
        )?;
        check_extents(stmt.query(params![first, last])?, "Pack", 16)
    })
}

/// Bound each page by parent id and stream its children in index order. A
/// single content's manifest can itself be larger than a page.
pub(super) fn pages(
    conn: &Connection,
    table: &str,
    id: &str,
    mut check_page: impl FnMut(i64, i64) -> Result<()>,
) -> Result<()> {
    let mut bounds = conn.prepare(&format!(
        "SELECT max({id}) FROM (
             SELECT {id} FROM {table} WHERE {id} >= ?1 ORDER BY {id} LIMIT ?2
         )"
    ))?;
    let mut first = i64::MIN;
    while let Some(last) =
        bounds.query_row(params![first, PAGE], |row| row.get::<_, Option<i64>>(0))?
    {
        check_page(first, last)?;
        let Some(next) = last.checked_add(1) else {
            break;
        };
        first = next;
    }
    Ok(())
}

struct Extents {
    id: i64,
    end: i64,
    count: Option<i64>,
    offset: i64,
    seen: i64,
}

impl Extents {
    fn finish(&self, kind: &str) -> Result<()> {
        let id = self.id;
        ensure!(
            self.count
                .map_or(self.seen != 0, |count| self.seen == count),
            "{kind} {id} has the wrong number of extents"
        );
        ensure!(
            self.offset == self.end,
            "{kind} {id} extents end at {}, expected {}",
            self.offset,
            self.end
        );
        Ok(())
    }
}

fn check_extents(mut rows: Rows<'_>, kind: &str, start: i64) -> Result<()> {
    let mut current: Option<Extents> = None;
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        if current.as_ref().is_none_or(|extents| extents.id != id) {
            if let Some(extents) = &current {
                extents.finish(kind)?;
            }
            current = Some(Extents {
                id,
                end: row.get(1)?,
                count: row.get(2)?,
                offset: start,
                seen: 0,
            });
        }
        if let (Some(extents), Some(offset)) = (&mut current, row.get::<_, Option<i64>>(4)?) {
            if extents.count.is_some() {
                let seq: i64 = row.get(3)?;
                ensure!(
                    seq == extents.seen,
                    "{kind} {id} has sequence {seq}, expected {}",
                    extents.seen
                );
            }
            ensure!(
                offset == extents.offset,
                "{kind} {id} has extent at {offset}, expected {}",
                extents.offset
            );
            let len: i64 = row
                .get(5)
                .with_context(|| format!("{kind} {id} extent length"))?;
            extents.offset = offset.checked_add(len).context("Extent length overflows")?;
            extents.seen += 1;
        }
    }
    if let Some(extents) = current {
        extents.finish(kind)?;
    }
    Ok(())
}
