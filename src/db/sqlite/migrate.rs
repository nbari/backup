//! Bring a catalog through the supported formats one durable step at a time.

#[cfg(test)]
pub(crate) mod fixture;
mod schema;
#[cfg(test)]
mod tests;

use super::{
    APPLICATION_ID, CATALOG_FORMAT, CatalogFormat, OLDEST_FORMAT, READ_ONLY, READ_UNCHANGING,
    application_id, catalog_cache, classify, format_number, has_table, unchanging,
};
use crate::{
    engine::lock::{CatalogLock, reader_lock},
    utils::format::escaped_path,
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use schema::{Schema, quote};
use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
};

type Step = fn(&Transaction<'_>, &Rebuild<'_>) -> Result<()>;

#[derive(Clone, Copy)]
pub(crate) struct Migration {
    pub release: &'static str,
    pub apply: Step,
}

// Entry i writes OLDEST_FORMAT + i + 1. A shipped entry and its schema stay fixed.
// Carry every format from 0.5.1 forward. Append each new format's step with
// its first release and append its schema below; never move the floor.
const OLDEST_RELEASE: &str = "0.5.1";
const MIGRATIONS: [Migration; 0] = [];
const _: () = assert!(MIGRATIONS.len() as u64 == (CATALOG_FORMAT - OLDEST_FORMAT).cast_unsigned());
// Keep the rebuild entry points checked in builds while no step is shipped.
const _: Step = |tx, rebuild| rebuild.tables(tx, |tables| tables.table("", |_, _| Ok(())));

const SCHEMAS: [&str; MIGRATIONS.len() + 1] = [include_str!(
    "../../../tests/fixtures/catalog/schema-48.sql"
)];

// Fresh catalogs stamped one format behind still have the current schema.
#[cfg(test)]
pub(crate) const CURRENT_SCHEMA: &str = {
    let [.., current] = SCHEMAS;
    current
};

#[derive(Clone, Copy)]
pub(crate) struct Formats {
    pub oldest: i64,
    pub current: i64,
    pub steps: &'static [Migration],
    pub schemas: &'static [&'static str],
}

#[cfg(test)]
thread_local! {
    static TEST_FORMATS: std::cell::Cell<Option<Formats>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn formats() -> Formats {
    #[cfg(test)]
    if let Some(formats) = TEST_FORMATS.get() {
        return formats;
    }
    Formats {
        oldest: OLDEST_FORMAT,
        current: CATALOG_FORMAT,
        steps: &MIGRATIONS,
        schemas: &SCHEMAS,
    }
}

#[cfg(test)]
pub(crate) fn test_formats(formats: Formats) -> impl Drop {
    struct Reset(Option<Formats>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_FORMATS.set(self.0);
        }
    }
    Reset(TEST_FORMATS.replace(Some(formats)))
}

impl Formats {
    fn offset(self, format: i64) -> Result<usize> {
        Ok(usize::try_from(
            format
                .checked_sub(self.oldest)
                .context("Invalid format offset")?,
        )?)
    }

    fn schema(self, format: i64) -> Result<Schema> {
        let sql = self
            .schemas
            .get(self.offset(format)?)
            .with_context(|| format!("Missing schema of format {format}"))?;
        Schema::parse(sql).with_context(|| format!("Cannot read schema of format {format}"))
    }

    fn release_for(self, format: i64) -> Result<Option<&'static str>> {
        // The initial production release names the oldest format. Later
        // formats are named by the steps that first write them.
        let offset = self.offset(format)?;
        let release = if offset == 0 {
            Some(OLDEST_RELEASE)
        } else {
            self.steps.get(offset - 1).map(|step| step.release)
        };
        // A release that ships several steps opens only its final format.
        Ok(release.filter(|release| {
            self.steps
                .get(offset)
                .is_none_or(|next| next.release != *release)
        }))
    }
}

fn older(conn: &Connection, path: &Path, formats: Formats) -> Result<Option<i64>> {
    match classify(conn, formats.oldest, formats.current)? {
        CatalogFormat::Supported(from) => Ok(Some(from)),
        other => {
            other.require_current(path, formats)?;
            Ok(None)
        }
    }
}

/// Run after acquiring the writer lock, before opening any reader of this catalog.
pub(crate) fn bring_forward(db_path: &Path, lock: &CatalogLock) -> Result<()> {
    let path = super::catalog_file(db_path)?;
    let name = path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .context("Invalid backup name")?;
    lock.ensure_covers(path.parent().context("Catalog has no directory")?, name)?;
    let formats = formats();
    let source = Connection::open_with_flags(&path, READ_ONLY)?;
    let Some(from) = older(&source, &path, formats)? else {
        return Ok(());
    };
    let _reader_gate = reader_lock(&std::fs::canonicalize(&path)?, true)?;
    catalog_cache(&source)?;
    check_source(&source, formats, from)?;
    let copy = keep_copy(&source, &path, from)
        .with_context(|| format!("Cannot keep a copy of catalog format {from}"))?;
    drop(source);
    let release = formats.release_for(from)?.map_or_else(
        || "No release opens this intermediate format directly".to_owned(),
        |release| format!("The copy can be read by backup {release}"),
    );
    let saved = format!(
        "Copy of format {from} kept at {}. {release}",
        escaped_path(&copy)
    );
    execute(&path, formats, from).with_context(|| saved.clone())?;
    let _ = writeln!(
        std::io::stderr(),
        "Brought the catalog from format {from} to {}. {saved}.",
        formats.current
    );
    Ok(())
}

pub(crate) fn bring_forward_private(path: &Path) -> Result<()> {
    let path = super::catalog_file(path)?;
    let formats = formats();
    let source = Connection::open_with_flags(&path, READ_ONLY)?;
    let Some(from) = older(&source, &path, formats)? else {
        return Ok(());
    };
    catalog_cache(&source)?;
    check_source(&source, formats, from)?;
    drop(source);
    execute(&path, formats, from)
}

fn check_source(conn: &Connection, formats: Formats, from: i64) -> Result<()> {
    (|| {
        formats.schema(from)?.compare(conn)?;
        foreign_keys(conn)
    })()
    .with_context(|| format!("Catalog does not match format {from}"))
}

fn execute(path: &Path, formats: Formats, from: i64) -> Result<()> {
    let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    catalog_cache(&conn)?;
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF; PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;",
    )?;
    for number in from..formats.current {
        let to = number + 1;
        run_step(&mut conn, formats, number, to)
            .with_context(|| format!("Migration from format {number} to {to} failed (catalog, journal or SQLite temporary files)"))?;
        if to != formats.current {
            conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
                .with_context(|| format!("Cannot checkpoint after migration to format {to}"))?;
        }
    }
    Ok(())
}

fn run_step(conn: &mut Connection, formats: Formats, from: i64, to: i64) -> Result<()> {
    let migration = formats
        .steps
        .get(formats.offset(from)?)
        .context("Missing migration step")?;
    run_step_with(conn, formats, *migration, from, to)
}

fn run_step_with(
    conn: &mut Connection,
    formats: Formats,
    migration: Migration,
    from: i64,
    to: i64,
) -> Result<()> {
    let source = formats.schema(from)?;
    let target = formats.schema(to)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(
        application_id(&tx)? == APPLICATION_ID && format_number(&tx)? == from,
        "Catalog mark or format changed before the step"
    );
    source.compare(&tx)?;
    foreign_keys(&tx)?;
    let before = source
        .of_kind("table")
        .map(|(name, _)| Ok((name, sequence(&tx, name)?)))
        .collect::<Result<Vec<_>>>()?;
    (migration.apply)(
        &tx,
        &Rebuild {
            source: &source,
            target: &target,
        },
    )?;
    foreign_keys(&tx)?;
    target.compare(&tx)?;
    ensure!(
        application_id(&tx)? == APPLICATION_ID,
        "Step changed the catalog mark"
    );
    for (name, old) in before {
        if let Some(old) = old
            && let Some((table, _)) = target
                .of_kind("table")
                .find(|(table, _)| table.eq_ignore_ascii_case(name))
        {
            let new = sequence(&tx, table)?;
            ensure!(
                new.unwrap_or(0) >= old,
                "sqlite_sequence for {table} went down from {old} to {new:?}"
            );
        }
    }
    tx.pragma_update(None, "user_version", to)?;
    tx.commit()?;
    Ok(())
}

fn foreign_keys(conn: &Connection) -> Result<()> {
    let mut query = conn.prepare("PRAGMA main.foreign_key_check")?;
    if let Some(row) = query.query([])?.next()? {
        return Err(anyhow!(
            "Foreign-key violation in {} row {:?}, referencing {} (constraint {})",
            row.get::<_, String>(0)?,
            row.get::<_, Option<i64>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?
        ));
    }
    Ok(())
}

const SEQUENCE: &str = "SELECT seq FROM main.sqlite_sequence WHERE name = ?1";
const RAISE_SEQUENCE: &str = "UPDATE main.sqlite_sequence SET seq = max(seq, ?2) WHERE name = ?1";
const INSERT_SEQUENCE: &str = "INSERT INTO main.sqlite_sequence (name, seq) VALUES (?1, ?2)";

fn sequence(conn: &Connection, name: &str) -> Result<Option<i64>> {
    if !has_table(conn, "sqlite_sequence")? {
        return Ok(None);
    }
    let mut query = conn.prepare(SEQUENCE)?;
    let mut rows = query.query([name])?;
    let value = rows.next()?.map(|row| row.get(0)).transpose()?;
    ensure!(
        rows.next()?.is_none(),
        "Duplicate sqlite_sequence rows for {name}"
    );
    Ok(value)
}

/// SQLite reparses the whole schema on rename, so views and triggers come
/// down together before a table is dropped and go back up after all rebuilds.
pub(crate) struct Rebuild<'a> {
    source: &'a Schema,
    target: &'a Schema,
}

impl Rebuild<'_> {
    // A shipped step uses these helpers. They are also used by the migrations
    // exercised in tests.
    pub(crate) fn tables(
        &self,
        tx: &Transaction<'_>,
        rebuild: impl FnOnce(&TableRebuild<'_, '_>) -> Result<()>,
    ) -> Result<()> {
        for kind in ["trigger", "view"] {
            for (name, _) in self.source.of_kind(kind) {
                tx.execute_batch(&format!("DROP {kind} main.{}", quote(name)))?;
            }
        }
        rebuild(&TableRebuild {
            tx,
            target: self.target,
        })?;
        for kind in ["view", "trigger"] {
            for (_, object) in self.target.of_kind(kind) {
                tx.execute_batch(&object.sql)?;
            }
        }
        Ok(())
    }
}

pub(crate) struct TableRebuild<'a, 'b> {
    tx: &'a Transaction<'b>,
    target: &'a Schema,
}

impl TableRebuild<'_, '_> {
    /// Pass the quoted name of the replacement to the step's row-copy code.
    pub(crate) fn table(
        &self,
        name: &str,
        copy: impl FnOnce(&Transaction<'_>, &str) -> Result<()>,
    ) -> Result<()> {
        const NEW: &str = "\"__backup_migration_table\"";
        let tx = self.tx;
        let sql = &self.target.table(name)?.sql;
        let old_sequence = sequence(tx, name)?;
        tx.execute_batch(&schema::renamed_table(sql, NEW)?)?;
        copy(tx, NEW)?;
        let quoted = quote(name);
        tx.execute_batch(&format!(
            "DROP TABLE main.{quoted}; ALTER TABLE main.{NEW} RENAME TO {quoted};"
        ))?;
        if let Some(old) = old_sequence
            && tx.execute(RAISE_SEQUENCE, rusqlite::params![name, old])? == 0
        {
            tx.execute(INSERT_SEQUENCE, rusqlite::params![name, old])?;
        }
        for (_, object) in self
            .target
            .of_kind("index")
            .filter(|(_, object)| object.table == name)
        {
            tx.execute_batch(&object.sql)?;
        }
        Ok(())
    }
}

const PAGE_COUNT: &str = "PRAGMA main.page_count";

fn keep_copy(source: &Connection, path: &Path, from: i64) -> Result<PathBuf> {
    use rusqlite::backup::{Backup, StepResult};
    use rustix::fs::{Mode, fchmod};
    let mut name = path
        .file_name()
        .context("Catalog has no file name")?
        .to_os_string();
    name.push(format!(".format-{from}"));
    let dir = path.parent().context("Catalog has no directory")?;
    let copy = dir.join(&name);
    name.push("-tmp-");
    let tmp = tempfile::Builder::new().prefix(&name).tempfile_in(dir)?;
    fchmod(tmp.as_file(), Mode::RUSR | Mode::WUSR)?;
    // Like the reader lock: what root makes here is the catalog owner's.
    crate::utils::stat::give_to_catalog_owner(tmp.as_file(), &rustix::fs::stat(path)?)?;
    let pages: i64 = source.query_row(PAGE_COUNT, [], |row| row.get(0))?;
    {
        let mut dest = Connection::open_with_flags(tmp.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        catalog_cache(&dest)?;
        dest.execute_batch("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
        {
            let backup = Backup::new(source, &mut dest)?;
            loop {
                match backup.step(1024)? {
                    StepResult::Done => break,
                    StepResult::More => {}
                    _ => return Err(anyhow!("Catalog is busy while making the copy")),
                }
            }
        }
        let mode: String = dest.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        ensure!(
            mode.eq_ignore_ascii_case("delete"),
            "Cannot make the copy a single file"
        );
        dest.close().map_err(|(_, err)| err)?;
    }
    tmp.as_file().sync_all()?;
    {
        let check = Connection::open_with_flags(unchanging(tmp.path()), READ_UNCHANGING)?;
        ensure!(
            application_id(&check)? == APPLICATION_ID
                && format_number(&check)? == from
                && check.query_row(PAGE_COUNT, [], |row| row.get::<_, i64>(0))? == pages,
            "The copy does not match the catalog mark, format and page count"
        );
    }
    // The error would keep the temporary copy for as long as it lives.
    tmp.persist(&copy).map_err(|err| err.error)?;
    File::open(dir)?.sync_all()?;
    Ok(copy)
}
