use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::Connection;
use std::collections::BTreeMap;

const OBJECTS: &str = "SELECT type, name, tbl_name, sql FROM main.sqlite_schema
    WHERE sql IS NOT NULL AND substr(name, 1, 7) != 'sqlite_'";

type Key = (String, String);

pub(super) struct Schema(BTreeMap<Key, Object>);

pub(super) struct Object {
    pub table: String,
    pub sql: String,
}

impl Schema {
    pub fn parse(sql: &str) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(sql)?;
        let mut schema = BTreeMap::new();
        each_object(&conn, |key, object| {
            schema.insert(key, object);
            Ok(())
        })?;
        Ok(Self(schema))
    }

    pub fn compare(&self, conn: &Connection) -> Result<()> {
        let mut missing = self.0.keys().collect::<std::collections::BTreeSet<_>>();
        each_object(conn, |key, object| {
            let (kind, name) = &key;
            let expected = self
                .0
                .get(&key)
                .with_context(|| format!("Unexpected {kind} {name}"))?;
            ensure!(
                object.table == expected.table && equivalent(&object.sql, &expected.sql),
                "Schema differs for {kind} {name}"
            );
            missing.remove(&key);
            Ok(())
        })?;
        if let Some((kind, name)) = missing.first() {
            return Err(anyhow!("Missing {kind} {name}"));
        }
        Ok(())
    }

    pub fn of_kind(&self, kind: &str) -> impl Iterator<Item = (&str, &Object)> {
        self.0
            .iter()
            .filter_map(move |((ty, name), object)| (ty == kind).then_some((name.as_str(), object)))
    }

    pub fn table(&self, name: &str) -> Result<&Object> {
        self.of_kind("table")
            .find_map(|(table, object)| (table == name).then_some(object))
            .with_context(|| format!("No table {name} in the target schema"))
    }
}

fn each_object(conn: &Connection, mut visit: impl FnMut(Key, Object) -> Result<()>) -> Result<()> {
    let mut query = conn.prepare(OBJECTS)?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        visit(
            (row.get(0)?, row.get(1)?),
            Object {
                table: row.get(2)?,
                sql: row.get(3)?,
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn text(conn: &Connection) -> Result<String> {
    use std::fmt::Write as _;
    let mut objects = BTreeMap::new();
    each_object(conn, |key, object| {
        objects.insert(key, object);
        Ok(())
    })?;
    let schema = Schema(objects);
    let mut text = String::new();
    for kind in ["table", "index", "view", "trigger"] {
        for (_, object) in schema.of_kind(kind) {
            writeln!(
                &mut text,
                "{};",
                tokens(&object.sql)
                    .map(identifier)
                    .collect::<Vec<_>>()
                    .join(" ")
            )?;
        }
    }
    Ok(text)
}

fn equivalent(left: &str, right: &str) -> bool {
    tokens(left)
        .map(identifier)
        .eq(tokens(right).map(identifier))
}

// A quoted keyword, such as "NULL", can have a different meaning bare.
// This is the bundled SQLite keyword list, plus its boolean literals.
const KEYWORDS: &str = "ABORT ACTION ADD AFTER ALL ALTER ALWAYS ANALYZE AND AS ASC ATTACH AUTOINCREMENT \
    BEFORE BEGIN BETWEEN BY CASCADE CASE CAST CHECK COLLATE COLUMN COMMIT CONFLICT \
    CONSTRAINT CREATE CROSS CURRENT CURRENT_DATE CURRENT_TIME CURRENT_TIMESTAMP DATABASE \
    DEFAULT DEFERRABLE DEFERRED DELETE DESC DETACH DISTINCT DO DROP EACH ELSE END ESCAPE \
    EXCEPT EXCLUDE EXCLUSIVE EXISTS EXPLAIN FAIL FALSE FILTER FIRST FOLLOWING FOR FOREIGN \
    FROM FULL GENERATED GLOB GROUP GROUPS HAVING IF IGNORE IMMEDIATE IN INDEX INDEXED \
    INITIALLY INNER INSERT INSTEAD INTERSECT INTO IS ISNULL JOIN KEY LAST LEFT LIKE LIMIT \
    MATCH MATERIALIZED NATURAL NO NOT NOTHING NOTNULL NULL NULLS OF OFFSET ON OR ORDER \
    OTHERS OUTER OVER PARTITION PLAN PRAGMA PRECEDING PRIMARY QUERY RAISE RANGE RECURSIVE \
    REFERENCES REGEXP REINDEX RELEASE RENAME REPLACE RESTRICT RETURNING RIGHT ROLLBACK \
    ROW ROWS SAVEPOINT SELECT SET TABLE TEMP TEMPORARY THEN TIES TO TRANSACTION TRIGGER \
    TRUE UNBOUNDED UNION UNIQUE UPDATE USING VACUUM VALUES VIEW VIRTUAL WHEN WHERE WINDOW \
    WITH WITHOUT";

pub(super) fn identifier(token: &str) -> std::borrow::Cow<'_, str> {
    for (open, close) in [('"', '"'), ('`', '`'), ('[', ']')] {
        if let Some(inside) = token
            .strip_prefix(open)
            .and_then(|text| text.strip_suffix(close))
        {
            let inside = if open != '[' && inside.contains(close) {
                std::borrow::Cow::Owned(
                    inside.replace(&close.to_string().repeat(2), &close.to_string()),
                )
            } else {
                std::borrow::Cow::Borrowed(inside)
            };
            if inside
                .chars()
                .next()
                .is_some_and(|c| word(c) && !c.is_ascii_digit())
                && inside.chars().all(word)
                && !KEYWORDS
                    .split_ascii_whitespace()
                    .any(|word| word.eq_ignore_ascii_case(&inside))
            {
                return inside;
            }
            return quote(&inside).into();
        }
    }
    token.into()
}

pub(super) fn tokens(mut sql: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        loop {
            sql = sql.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if let Some(comment) = sql.strip_prefix("--") {
                sql = comment
                    .find('\n')
                    .and_then(|end| comment.get(end..))
                    .unwrap_or_default();
            } else if let Some(comment) = sql.strip_prefix("/*") {
                sql = comment
                    .find("*/")
                    .and_then(|end| comment.get(end + 2..))
                    .unwrap_or_default();
            } else {
                break;
            }
        }
        let len = token_len(sql)?;
        let (token, rest) = sql.split_at_checked(len)?;
        sql = rest;
        Some(token)
    })
}

fn token_len(sql: &str) -> Option<usize> {
    let first = sql.chars().next()?;
    if matches!(first, 'x' | 'X') && sql.get(1..).is_some_and(|rest| rest.starts_with('\'')) {
        return sql.get(1..).map(|rest| 1 + quoted_len(rest, '\''));
    }
    if matches!(first, '\'' | '"' | '`' | '[') {
        return Some(quoted_len(sql, first));
    }
    if first.is_ascii_digit()
        || first == '.' && sql.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
    {
        return Some(number_len(sql));
    }
    if word(first) {
        return Some(sql.find(|c| !word(c)).unwrap_or(sql.len()));
    }
    for operator in ["->>", "->", "||", "<<", ">>", "<=", ">=", "<>", "!=", "=="] {
        if sql.starts_with(operator) {
            return Some(operator.len());
        }
    }
    Some(first.len_utf8())
}

fn quoted_len(sql: &str, first: char) -> usize {
    let close = if first == '[' { ']' } else { first };
    let mut chars = sql.char_indices().skip(1).peekable();
    while let Some((index, ch)) = chars.next() {
        if ch == close {
            if first != '[' && chars.peek().is_some_and(|(_, next)| *next == close) {
                chars.next();
            } else {
                return index + 1;
            }
        }
    }
    sql.len()
}

fn number_len(sql: &str) -> usize {
    let mut previous = ' ';
    for (index, ch) in sql.char_indices() {
        if !word(ch) && ch != '.' && !(matches!(ch, '+' | '-') && matches!(previous, 'e' | 'E')) {
            return index;
        }
        previous = ch;
    }
    sql.len()
}

fn word(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$') || !ch.is_ascii()
}

/// Replace just the table name in text returned by `sqlite_schema`.
pub(super) fn renamed_table(sql: &str, temporary: &str) -> Result<String> {
    let name = tokens(sql).nth(2).context("Missing CREATE TABLE name")?;
    let begin = sql.len() - sql.trim_start().len();
    let offset = sql
        .get(begin..)
        .and_then(|rest| {
            let after_create = rest.strip_prefix("CREATE TABLE")?;
            Some(sql.len() - after_create.trim_start().len())
        })
        .context("Expected CREATE TABLE")?;
    let after = sql
        .get(offset..)
        .and_then(|rest| rest.strip_prefix(name))
        .context("Expected table name after CREATE TABLE")?;
    Ok(format!("CREATE TABLE {temporary}{after}"))
}

pub(super) fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_schema_compares_identifiers_and_keeps_literals() {
        assert!(equivalent(
            "CREATE TABLE [t] (c DEFAULT 'x  -- y')",
            "CREATE /* c */ TABLE \"t\"(c DEFAULT 'x  -- y')"
        ));
        assert!(!equivalent("SELECT 'a  b'", "SELECT 'a b'"));
        assert!(!equivalent("SELECT 1 - -2", "SELECT 1 --2"));
        assert!(!equivalent("SELECT x'0f'", "SELECT x '0f'"));
        assert!(!equivalent("SELECT \"NULL\"", "SELECT NULL"));
        assert!(!equivalent("SELECT \"1\"", "SELECT 1"));
    }

    /// What a step must not lose or change is never folded away.
    #[test]
    fn migration_schema_keeps_every_real_difference() {
        const TRIGGER: &str = "CREATE TRIGGER g AFTER INSERT ON t BEGIN DELETE FROM t WHERE c = ";
        let trigger = |value: &str| format!("{TRIGGER}{value}; END");
        for (left, right) in [
            (
                "CREATE TABLE t (c TEXT CHECK (length(c) > 0))",
                "CREATE TABLE t (c TEXT)",
            ),
            (
                "CREATE TABLE t (c TEXT CHECK (length(c) > 0))",
                "CREATE TABLE t (c TEXT CHECK (length(c) > 1))",
            ),
            ("CREATE TABLE t (c TEXT)", "CREATE TABLE t (c TEXT, d TEXT)"),
            ("CREATE TABLE t (c TEXT)", "CREATE TABLE t (c BLOB)"),
            (
                "CREATE TABLE t (c TEXT)",
                "CREATE TABLE t (c TEXT NOT NULL)",
            ),
            ("CREATE TABLE t (c TEXT) STRICT", "CREATE TABLE t (c TEXT)"),
            (
                "CREATE TABLE t (c INTEGER PRIMARY KEY AUTOINCREMENT)",
                "CREATE TABLE t (c INTEGER PRIMARY KEY)",
            ),
            (
                "CREATE TABLE t (c REFERENCES u(id) ON DELETE CASCADE)",
                "CREATE TABLE t (c REFERENCES u(id))",
            ),
            (
                "CREATE INDEX i ON t (c) WHERE c IS NOT NULL",
                "CREATE INDEX i ON t (c)",
            ),
            (
                "CREATE INDEX i ON t (c) WHERE c > 0",
                "CREATE INDEX i ON t (c) WHERE c > 1",
            ),
            ("CREATE UNIQUE INDEX i ON t (c)", "CREATE INDEX i ON t (c)"),
            (
                "CREATE VIEW v AS SELECT c FROM t",
                "CREATE VIEW v AS SELECT c FROM t WHERE c > 0",
            ),
            (trigger("1").as_str(), trigger("2").as_str()),
        ] {
            assert!(!equivalent(left, right), "{left} / {right}");
        }
    }

    #[test]
    fn migration_schema_queries_use_no_temporary_btrees() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        super::super::super::assert_indexed_queries(&conn, [("schema objects", OBJECTS)])
    }
}
