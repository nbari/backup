//! A newer catalog can explain its refusal, never authorize an open.
use super::{super::CONFIG_SCHEMA, schema};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, Transaction, params};

const MAX_BYTES: u8 = 32;

fn key(format: i64) -> String {
    format!("minimum_release:{format}")
}

pub(in crate::db::sqlite) fn stamp_current(tx: &Transaction<'_>) -> Result<()> {
    let formats = super::formats();
    let release = formats
        .release_for(formats.current)?
        .context("Missing first release of current catalog format")?;
    stamp(tx, formats.current, release)
}

pub(super) fn stamp(tx: &Transaction<'_>, format: i64, release: &str) -> Result<()> {
    if format > super::OLDEST_FORMAT {
        ensure!(
            release.len() <= usize::from(MAX_BYTES) && canonical(release),
            "Invalid first release of catalog format {format}"
        );
        tx.execute(
            "INSERT INTO main.Config(name, value) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![key(format), release],
        )?;
    }
    tx.pragma_update(None, "user_version", format)?;
    Ok(())
}

fn canonical(release: &str) -> bool {
    let mut parts = release.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            !part.starts_with('+')
                && (part == "0" || !part.starts_with('0'))
                && part.parse::<u64>().is_ok()
        })
    }) && parts.next().is_none()
}

// Fold only bare keywords of this declaration, never names or type spellings.
// The migration schema comparison stays case-sensitive.
fn frozen_config(sql: &str) -> bool {
    const KEYWORDS: [&str; 7] = ["CREATE", "TABLE", "PRIMARY", "KEY", "NOT", "NULL", "STRICT"];
    schema::tokens(sql)
        .map(|token| {
            KEYWORDS
                .into_iter()
                .find(|keyword| keyword.eq_ignore_ascii_case(token))
                .map_or_else(|| schema::identifier(token), Into::into)
        })
        .eq(schema::tokens(CONFIG_SCHEMA))
}

// Stay on the classification snapshot. Neither a view nor a table with
// different columns or a different key has the frozen Config contract.
fn lookup(conn: &Connection, format: i64) -> rusqlite::Result<Option<String>> {
    let frozen = conn.query_row(
        "SELECT sql FROM main.sqlite_schema WHERE type = 'table' AND name = 'Config'",
        [],
        |row| Ok(frozen_config(row.get_ref(0)?.as_str()?)),
    )?;
    if !frozen {
        return Ok(None);
    }
    conn.query_row(
        "SELECT value FROM main.Config WHERE name = ?1 AND octet_length(value) <= ?2",
        params![key(format), MAX_BYTES],
        |row| {
            // Borrow TEXT only. Parsing each entire unsigned component also
            // rejects whitespace, controls (including NUL) and overflow.
            let release = row.get_ref(0)?.as_str()?;
            Ok(canonical(release).then(|| {
                format!("the catalog reports that format {format} needs backup {release} or later")
            }))
        },
    )
}

pub(in crate::db::sqlite) fn report(conn: &Connection, format: i64) -> Option<String> {
    // A missing row, bad value or failed read must not replace the refusal.
    lookup(conn, format).unwrap_or_default()
}
