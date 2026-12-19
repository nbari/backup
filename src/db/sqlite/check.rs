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
    check_recipients(conn)?;
    check_packs(conn)
}

/// The most recipients a backup has: the founding one and 15 more.
const MAX_RECIPIENTS: i64 = 16;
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
        count <= MAX_RECIPIENTS,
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
    let mut stmt = conn.prepare(
        "SELECT path_id, name, first_version, last_version
         FROM Entries INDEXED BY idx_entries_path_history
         WHERE (path_id, name, first_version) >= (?1, ?2, ?3)
         ORDER BY path_id, name, first_version
         LIMIT ?4 OFFSET ?5",
    )?;
    let (mut path, mut name, mut first, mut last) = (i64::MIN, Vec::new(), i64::MIN, None);
    let mut has_previous = false;
    loop {
        // Start at the previous page's last row and skip it. Its interval
        // still matters if this page begins with another row for that name.
        let mut rows = stmt.query(params![path, name, first, PAGE, i64::from(has_previous)])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            let next_path: i64 = row.get(0)?;
            let next_name: Vec<u8> = row.get(1)?;
            let next_first: i64 = row.get(2)?;
            ensure!(
                !has_previous
                    || path != next_path
                    || name != next_name
                    || last.is_some_and(|end| end < next_first),
                "Entries for path ID {path} have overlapping version intervals starting at {first} and {next_first}"
            );
            (path, name, first, last) = (
                next_path,
                next_name,
                next_first,
                row.get::<_, Option<i64>>(3)?,
            );
            has_previous = true;
            count += 1;
        }
        if count < PAGE {
            return Ok(());
        }
    }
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
