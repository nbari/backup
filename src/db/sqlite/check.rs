//! Check catalog invariants that span rows.

use super::{MAX_PATH_BYTES, SqliteCatalog, public_key_in};
use crate::utils::chunk::PACK_MAX_ENCODINGS;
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
    allocation_counters(conn)?;
    check_history(conn)?;
    super::attributes::check(conn)?;
    check_recipients(conn)?;
    super::format1::check(conn)?;
    check_packs(conn)?;
    check_history_rows(conn)?;
    check_destination_targets(conn)?;
    check_resolved_paths(conn)?;
    let started = std::time::Instant::now();
    let mut structure = conn.prepare("PRAGMA quick_check(1)")?;
    let checked: String = structure.query_row([], |row| row.get(0))?;
    ensure!(checked == "ok", "{checked}");
    tracing::debug!("Checked catalog structure in {:?}", started.elapsed());
    let started = std::time::Instant::now();
    // These tables can contain expired references. The history and extent
    // checks cover their live rows and every entry of a present pack.
    let broken: Option<(String, String)> = conn
        .query_row(
            "SELECT t.name, fk.parent FROM sqlite_schema AS t
         CROSS JOIN pragma_foreign_key_check(t.name) AS fk
         WHERE t.type = 'table'
           AND t.name NOT IN ('Entries', 'Ends', 'Contents', 'ContentChunks', 'PackEntries')
         LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((table, parent)) = broken {
        anyhow::bail!("A {table} reference to {parent} is missing");
    }
    tracing::debug!("Checked catalog foreign keys in {:?}", started.elapsed());
    Ok(())
}

fn sequence_counters(conn: &Connection) -> Result<()> {
    let invalid: bool = conn.query_one(
        "SELECT EXISTS (
            SELECT 1 FROM sqlite_sequence GROUP BY name
            HAVING count(*) != 1 OR typeof(name) != 'text'
                OR typeof(seq) != 'integer' OR seq < 0
        )",
        [],
        |row| row.get(0),
    )?;
    ensure!(!invalid, "Invalid catalog allocation counter");
    Ok(())
}

// Expired manifests and maps still reserve the identifiers they refer to.
macro_rules! pack_and_content_floors {
    () => {
        "SELECT 'Chunks' AS name, max(
            coalesce((SELECT max(chunk_id) FROM Chunks), 0),
            coalesce((SELECT max(chunk_id) FROM Encodings), 0),
            coalesce((SELECT max(chunk_id) FROM ContentChunks), 0),
            coalesce((SELECT max(chunk_id) FROM Contents WHERE chunk_id IS NOT NULL), 0)
        ) AS highwater
        UNION ALL SELECT 'Keys', max(
            coalesce((SELECT max(key_id) FROM Keys), 0),
            coalesce((SELECT max(key_id) FROM Encodings), 0)
        )
        UNION ALL SELECT 'Encodings', max(
            coalesce((SELECT max(enc_id) FROM Encodings), 0),
            coalesce((SELECT max(enc_id) FROM PackEntries), 0)
        )
        UNION ALL SELECT 'Packs', max(
            coalesce((SELECT max(pack_id) FROM Packs), 0),
            coalesce((SELECT max(pack_id) FROM PackEntries), 0)
        )
        UNION ALL SELECT 'Contents', max(
            coalesce((SELECT max(content_id) FROM Contents), 0),
            coalesce((SELECT max(content_id) FROM ContentChunks), 0),
            coalesce((SELECT max(content_id) FROM Entries), 0),
            coalesce((SELECT max(content_id) FROM AttributeContents), 0)
        )"
    };
}

macro_rules! allocation_check {
    ($($floors:expr),+ $(,)?) => {
        concat!(
            "SELECT name FROM (", $($floors),+,
            ") AS high LEFT JOIN sqlite_sequence AS seq USING (name)
             WHERE coalesce(seq.seq, 0) < high.highwater LIMIT 1"
        )
    };
}

pub(super) fn allocation_counters(conn: &Connection) -> Result<()> {
    check_allocation(
        conn,
        allocation_check!(
            pack_and_content_floors!(),
            " UNION ALL SELECT 'Versions', max(version_id) FROM (
            SELECT max(version_id) AS version_id FROM Versions
            UNION ALL SELECT max(version_id) FROM PrunedVersions
            UNION ALL SELECT max(first_version) FROM Entries
            UNION ALL SELECT max(last_version) FROM Ends
            UNION ALL SELECT max(first_version) FROM LinkGroups
            UNION ALL SELECT max(latest_version) FROM Publications
        )
        UNION ALL SELECT 'Paths', max(path_id) FROM Paths
        UNION ALL SELECT 'Names', max(name_id) FROM Names
        UNION ALL SELECT 'LinkGroups', max(link_group) FROM LinkGroups
        UNION ALL SELECT 'Entries', max(entry_id) FROM Entries
        UNION ALL SELECT 'AttributeSets', max(set_id) FROM AttributeSets
        UNION ALL SELECT 'Sources', max(source_id) FROM Sources
        UNION ALL SELECT 'Destinations', max(dest_id) FROM Destinations
        UNION ALL SELECT 'Sessions', max(session_id) FROM Sessions
        UNION ALL SELECT 'Recipients', max(recipient_id) FROM Recipients",
        ),
    )
}

// Also guard the pack and content transactions of an already opened writer.
pub(super) fn pack_and_content_counters(conn: &Connection) -> Result<()> {
    check_allocation(conn, allocation_check!(pack_and_content_floors!()))
}

fn check_allocation(conn: &Connection, sql: &str) -> Result<()> {
    sequence_counters(conn)?;
    let lowered: Option<String> = conn
        .prepare_cached(sql)?
        .query_row([], |row| row.get(0))
        .optional()?;
    if let Some(table) = lowered {
        anyhow::bail!("The {table} catalog sequence is below its highest allocated identifier");
    }
    Ok(())
}

use super::recipients::MAX_RECIPIENTS;
/// How many recipients there are, and how many have no slot. At most a
/// few rows, read whole.
pub(super) const RECIPIENT_COUNTS: &str =
    "SELECT count(*), count(*) FILTER (WHERE slot IS NULL) FROM Recipients WHERE suite = 0";
/// The recipient without a slot.
pub(super) const FOUNDING_RECIPIENT: &str =
    "SELECT public_key, state FROM Recipients WHERE suite = 0 AND slot IS NULL";
/// The first current key in a range that lacks a wrap for an active recipient.
/// LIMIT keeps the recipient scan correlated instead of building an automatic
/// index over the at most 16 recipients.
pub(super) const INVALID_KEY: &str = "SELECT k.key_id FROM Keys AS k NOT INDEXED
    WHERE k.key_id BETWEEN ?1 AND ?2
      AND k.session_id IS NULL AND k.retired = 0 AND EXISTS (
          SELECT 1 FROM Recipients AS r
          WHERE r.suite = 0 AND r.state = 'active' AND NOT EXISTS (
              SELECT 1 FROM KeyWraps AS w
              WHERE w.key_id = k.key_id AND w.recipient_id = r.recipient_id
          )
          LIMIT 1
      )
    ORDER BY k.key_id LIMIT 1";

/// One recipient has no slot: the founding one, whose key is the backup's
/// public key, and which is active. Every other has its slot, and there are
/// at most 16.
fn check_recipients(conn: &Connection) -> Result<()> {
    let (count, without_slot): (i64, i64) =
        conn.query_row(RECIPIENT_COUNTS, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    if count == 0
        && super::format1::State::read(conn)?.is_some()
        && !conn.query_one(
            "SELECT EXISTS(SELECT 1 FROM Config WHERE name='public_key')",
            [],
            |row| row.get::<_, bool>(0),
        )?
    {
        return Ok(());
    }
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
    let mut labels = conn.prepare("SELECT label FROM Versions WHERE label IS NOT NULL")?;
    let mut rows = labels.query([])?;
    while let Some(row) = rows.next()? {
        let text = row.get_ref(0)?.as_str()?;
        ensure!(
            super::history::label(text)?.is_some(),
            "Empty version label"
        );
    }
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
    let mut next_kept = conn.prepare(NEXT_KEPT)?;
    let (mut path, mut name, mut max_end) = (0, Vec::new(), 0);
    while let Some(row) = rows.next()? {
        let next_path: i64 = row.get(0)?;
        let next_name = row.get_ref(1)?.as_blob()?;
        let next_first: i64 = row.get(2)?;
        let next_last: Option<i64> = row.get(3)?;
        let end = next_last.unwrap_or(i64::MAX);
        if path != next_path || name != next_name {
            (path, max_end) = (next_path, 0);
            name.clear();
            name.extend_from_slice(next_name);
        }
        let overlap_end = max_end.min(end);
        if next_first <= overlap_end {
            let kept: Option<i64> = next_kept.query_row([next_first], |row| row.get(0))?;
            ensure!(
                kept.is_none_or(|version| version > overlap_end),
                "Entries for path ID {path} have overlapping version intervals in a completed version"
            );
        }
        max_end = max_end.max(end);
        let transition = transitions.partition_point(|&(before, _)| before < next_first);
        ensure!(
            transitions
                .get(transition)
                .is_none_or(|&(_, after)| { next_last.is_some_and(|end| end < after) }),
            "An entry spans catalogs scanned on different systems"
        );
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
        "SELECT path, NULL FROM Paths
         UNION ALL SELECT path, detail FROM UnreadRoots
         UNION ALL SELECT path, NULL FROM MountPoints
         UNION ALL SELECT path, NULL FROM Sources",
    )?;
    let mut paths = paths.query([])?;
    while let Some(row) = paths.next()? {
        let path = row.get_ref(0)?.as_blob()?;
        ensure!(
            valid_absolute_path(path),
            "Invalid absolute byte path in catalog history"
        );
        let detail = row.get_ref(1)?;
        if detail != rusqlite::types::ValueRef::Null {
            ensure!(
                detail.as_str().context("Invalid unread root detail")?.len() <= MAX_PATH_BYTES,
                "Unread root detail exceeds the catalog byte limit"
            );
        }
    }
    Ok(())
}

pub(super) fn valid_absolute_path(path: &[u8]) -> bool {
    path.len() <= MAX_PATH_BYTES
        && (path == b"/"
            || path
                .strip_prefix(b"/")
                .is_some_and(|tail| tail.split(|byte| *byte == b'/').all(valid_name)))
}

fn check_destination_targets(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("SELECT target FROM Destinations")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let target = row
            .get_ref(0)?
            .as_str()
            .context("Invalid destination target")?;
        ensure!(
            (1..=MAX_PATH_BYTES).contains(&target.len()) && !target.as_bytes().contains(&0),
            "Invalid destination target"
        );
    }
    Ok(())
}

fn valid_name(bytes: &[u8]) -> bool {
    !bytes.is_empty() && !matches!(bytes, b"." | b"..") && !bytes.contains(&0)
}

const HISTORY_CHECKS: &[(&str, &str)] = &[
    (
        "Invalid destination publication state",
        "SELECT EXISTS (
            SELECT 1 FROM Destinations AS d LEFT JOIN DestinationAttempts AS a USING (dest_id)
            WHERE a.dest_id IS NULL OR a.acked_gen > d.floor_gen
        )",
    ),
    (
        "Invalid exclude pattern",
        "SELECT EXISTS (SELECT 1 FROM Excludes WHERE length(pattern) NOT BETWEEN 1 AND 65536)",
    ),
    (
        "Catalog object generation ranges overlap",
        "SELECT EXISTS (
            SELECT 1 FROM (
                SELECT first_gen, lag(last_gen) OVER (
                    PARTITION BY dest_id, kind, hash ORDER BY first_gen
                ) AS previous_end FROM CatalogObjects
            ) WHERE first_gen <= previous_end
        )",
    ),
    (
        "A retained head lacks matching catalog manifest coverage",
        "SELECT EXISTS (
            SELECT 1 FROM PublicationHeads AS h
            WHERE h.retained = 1 AND h.state = 'acknowledged' AND NOT EXISTS (
                SELECT 1 FROM CatalogObjects AS o
                WHERE o.dest_id = h.dest_id AND o.kind = 'manifest'
                  AND o.hash = h.manifest_digest AND o.len = h.manifest_len
                  AND o.first_gen = h.gen AND o.last_gen = h.gen
            )
        )",
    ),
    (
        "Invalid entry state, name, size, metadata, or history boundary",
        "SELECT EXISTS (
            SELECT 1 FROM Entries AS e
            LEFT JOIN Ends AS x USING (entry_id)
            WHERE e.entry_id <= 0 OR e.path_id <= 0 OR e.first_version <= 0
               OR e.content_id <= 0 OR e.link_group <= 0 OR e.attrs_id <= 0
               OR e.user_name_id <= 0 OR e.group_name_id <= 0
               OR e.is_active != (x.entry_id IS NULL)
               OR x.last_version < e.first_version
               OR instr(e.name, x'00') != 0 OR instr(e.name, x'2F') != 0
               OR e.name IN (x'2E', x'2E2E')
        )",
    ),
    (
        "Invalid entry state, name, size, or live reference",
        "SELECT EXISTS (
            SELECT 1 FROM LiveEntries CROSS JOIN Entries AS e USING (entry_id)
            LEFT JOIN Paths AS p ON p.path_id = e.path_id
            LEFT JOIN Contents AS c ON c.content_id = e.content_id
            LEFT JOIN LinkGroups AS l ON l.link_group = e.link_group
            LEFT JOIN Names AS u ON u.name_id = e.user_name_id
            LEFT JOIN Names AS g ON g.name_id = e.group_name_id
            WHERE p.path_id IS NULL
               OR (e.kind = 'file' AND e.size IS NOT c.size)
               OR (e.link_group IS NOT NULL AND l.link_group IS NULL)
               OR (e.user_name_id IS NOT NULL AND u.kind IS NOT 'user')
               OR (e.group_name_id IS NOT NULL AND g.kind IS NOT 'group')
        )",
    ),
    (
        "Invalid history identifier or missing version",
        "SELECT EXISTS (
            SELECT 1 FROM Versions WHERE version_id <= 0
              OR (completed_at IS NOT NULL AND scanned_at IS NULL)
            UNION ALL SELECT 1 FROM Paths WHERE path_id <= 0
            UNION ALL SELECT 1 FROM LinkGroups WHERE link_group <= 0 OR first_version <= 0
            UNION ALL SELECT 1 FROM Ends WHERE entry_id <= 0
            UNION ALL SELECT 1 FROM Contents WHERE chunk_id <= 0
            UNION ALL SELECT 1 FROM ContentChunks WHERE content_id <= 0 OR chunk_id <= 0
            UNION ALL SELECT 1 FROM PackEntries WHERE pack_id <= 0 OR enc_id <= 0
            UNION ALL SELECT 1 FROM Names WHERE name_id <= 0 OR length(name) = 0 OR instr(name, x'00') != 0
            UNION ALL SELECT 1 FROM PrunedVersions JOIN Versions USING (version_id)
            UNION ALL SELECT 1 FROM UnreadRoots AS r JOIN Versions USING (version_id)
              WHERE completed_at IS NULL
            UNION ALL SELECT 1 FROM MountPoints JOIN Versions USING (version_id)
              WHERE completed_at IS NULL
            UNION ALL SELECT 1 FROM HeldVersions JOIN Versions USING (version_id)
              WHERE completed_at IS NULL
        )",
    ),
];

fn check_resolved_paths(conn: &Connection) -> Result<()> {
    let too_long: bool = conn.query_one(
        "SELECT EXISTS (
            SELECT 1 FROM Entries WHERE length(target) > ?1 OR length(name) > ?1
            UNION ALL
            SELECT 1 FROM LiveEntries CROSS JOIN Entries AS e USING (entry_id)
            CROSS JOIN Paths AS p USING (path_id)
            WHERE length(p.path) + length(e.name) + (p.path != x'2F' AND e.name != x'') > ?1
        )",
        [i64::try_from(MAX_PATH_BYTES)?],
        |row| row.get(0),
    )?;
    ensure!(
        !too_long,
        "Entry path or symlink target exceeds the catalog byte limit"
    );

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

fn check_packs(conn: &Connection) -> Result<()> {
    let lost_expired: bool = conn.query_one(
        "WITH live AS MATERIALIZED (SELECT chunk_id FROM LiveChunks)
         SELECT EXISTS (
            SELECT 1 FROM LostChunks AS lost LEFT JOIN live USING (chunk_id)
            WHERE live.chunk_id IS NULL
         )",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !lost_expired,
        "A given-up chunk is not used by any completed version"
    );
    content_extents(conn, None)?;
    let mut lengths = conn.prepare(
        "SELECT e.enc_id, e.codec, e.enc_len, k.session_id IS NOT NULL
         FROM Encodings e LEFT JOIN Keys k USING(key_id)",
    )?;
    let mut rows = lengths.query([])?;
    while let Some(row) = rows.next()? {
        let len = usize::try_from(row.get::<_, i64>(2)?)?;
        ensure!(
            if row.get(3)? {
                crate::format1::chunk::encoding_length(len).is_ok()
            } else {
                crate::utils::chunk::valid_encoding_extent(row.get(1)?, len)
            },
            "Encoding {} has an invalid framed length",
            row.get::<_, i64>(0)?
        );
    }
    pack_extents(conn)?;

    check_live_encodings(conn)?;

    pages(conn, "Keys", "key_id", |first, last| {
        // A current key needs a wrap for each active recipient. A key used
        // only for coverage may be retired or absent.
        let invalid: Option<i64> = conn
            .prepare_cached(INVALID_KEY)?
            .query_row(params![first, last], |row| row.get(0))
            .optional()?;
        if let Some(id) = invalid {
            anyhow::bail!("Live key {id} has no wrap for an active recipient");
        }
        Ok(())
    })?;
    Ok(())
}

fn check_live_encodings(conn: &Connection) -> Result<()> {
    use crate::utils::chunk::valid_encoding_length;
    let mut live = conn.prepare(
        "WITH live AS MATERIALIZED (SELECT chunk_id FROM LiveChunks)
         SELECT e.enc_id, e.codec, c.size, e.enc_len, k.kind, k.retired, k.session_id IS NOT NULL FROM live
         CROSS JOIN Encodings AS e USING (chunk_id)
         LEFT JOIN Chunks AS c USING (chunk_id)
         LEFT JOIN Keys AS k USING (key_id)
         WHERE EXISTS (SELECT 1 FROM PackEntries AS pe
                       CROSS JOIN Packs USING (pack_id) WHERE pe.enc_id = e.enc_id)",
    )?;
    let mut rows = live.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let size: Option<i64> = row.get(2)?;
        let kind: Option<String> = row.get(4)?;
        let retired: Option<bool> = row.get(5)?;
        ensure!(
            retired != Some(true),
            "A retired key still has encodings for a live chunk"
        );
        let size = size
            .filter(|_| kind.as_deref() == Some("pack"))
            .with_context(|| {
                format!("A live pack encoding has a missing chunk or unusable key (encoding {id})")
            })?;
        let size = usize::try_from(size)?;
        let len = usize::try_from(row.get::<_, i64>(3)?)?;
        ensure!(
            if row.get(6)? {
                crate::format1::chunk::valid_encoding_length(row.get(1)?, size, len)
            } else {
                valid_encoding_length(row.get(1)?, size, len)
            },
            "Live encoding {id} has an invalid length"
        );
    }
    Ok(())
}

/// With no id, only contents reached by a kept version have extents to check.
pub(super) fn content_extents(conn: &Connection, candidate: Option<i64>) -> Result<()> {
    let mut stmt = conn.prepare_cached(
        "WITH selected AS MATERIALIZED (
            SELECT f.content_id, f.form, f.size, f.chunks, f.chunk_id
            FROM LiveContents CROSS JOIN Contents AS f USING (content_id)
            WHERE ?1 IS NULL
            UNION ALL
            SELECT content_id, form, size, chunks, chunk_id FROM Contents WHERE content_id = ?1
         )
         SELECT f.content_id, f.size, f.chunks, cc.seq, cc.offset, c.size,
                f.form != 2 AND cc.seq IS NOT NULL
         FROM selected AS f
         LEFT JOIN ContentChunks AS cc USING (content_id)
         LEFT JOIN Chunks AS c ON c.chunk_id = cc.chunk_id
         WHERE f.form != 1 OR cc.seq IS NOT NULL
         UNION ALL
         SELECT f.content_id, f.size, f.chunks, 0, 0, c.size, 0
         FROM selected AS f LEFT JOIN Chunks AS c USING (chunk_id)
         WHERE f.form = 1
         ORDER BY 1, 4",
    )?;
    check_extents(stmt.query([candidate])?, "Content", 0)
}

pub(super) fn pack_extents(conn: &Connection) -> Result<()> {
    pages(conn, "Packs", "pack_id", |first, last| {
        let mut stmt = conn.prepare_cached(
            "SELECT p.pack_id, p.body_len, NULL, NULL, pe.offset, e.enc_len, 0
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

// Only invalid framing authorizes dropping an expired identity. A failed
// catalog read or a SQL error must propagate to the writer.
#[derive(Debug)]
pub(super) struct InvalidExtents(String);

impl std::fmt::Display for InvalidExtents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvalidExtents {}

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
        if !self.count.map_or_else(
            || usize::try_from(self.seen).is_ok_and(|n| (1..=PACK_MAX_ENCODINGS).contains(&n)),
            |count| self.seen == count,
        ) {
            return Err(
                InvalidExtents(format!("{kind} {id} has the wrong number of extents")).into(),
            );
        }
        if self.offset != self.end {
            return Err(InvalidExtents(format!(
                "{kind} {id} extents end at {}, expected {}",
                self.offset, self.end
            ))
            .into());
        }
        Ok(())
    }
}

fn check_extents(mut rows: Rows<'_>, kind: &str, start: i64) -> Result<()> {
    let mut current: Option<Extents> = None;
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        if row.get(6)? {
            return Err(
                InvalidExtents("Only multi-chunk content can have manifest rows".into()).into(),
            );
        }
        if current
            .as_ref()
            .is_none_or(|extents: &Extents| extents.id != id)
        {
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
                if seq != extents.seen {
                    return Err(InvalidExtents(format!(
                        "{kind} {id} has sequence {seq}, expected {}",
                        extents.seen
                    ))
                    .into());
                }
            }
            if offset != extents.offset {
                return Err(InvalidExtents(format!(
                    "{kind} {id} has extent at {offset}, expected {}",
                    extents.offset
                ))
                .into());
            }
            let len: Option<i64> = row.get(5)?;
            let len =
                len.ok_or_else(|| InvalidExtents(format!("{kind} {id} extent length is missing")))?;
            extents.offset = offset
                .checked_add(len)
                .ok_or_else(|| InvalidExtents("Extent length overflows".into()))?;
            extents.seen += 1;
        }
    }
    if let Some(extents) = current {
        extents.finish(kind)?;
    }
    Ok(())
}
