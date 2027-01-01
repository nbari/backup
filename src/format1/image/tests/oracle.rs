use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    os::unix::ffi::OsStringExt as _,
};

use rand::{RngExt as _, rngs::StdRng, seq::IndexedRandom as _};
use rusqlite::{
    Connection, ErrorCode, params,
    types::{FromSql, Type, Value, ValueRef},
};

use super::{
    super::{
        CatalogPiece, Chunk, Content, Entry, ImageKind, ImagePair, Location, Result, RetainedHead,
        Version,
    },
    Test, refused,
};

struct Column {
    name: String,
    primary_key: bool,
}

struct Table {
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
}

#[derive(Clone, Copy)]
struct Row<'a> {
    columns: &'a [Column],
    cells: &'a [Value],
}

impl Row<'_> {
    fn unsigned(&self, name: &str) -> Test<u64> {
        Ok(u64::try_from(self.value::<i64>(name)?)?)
    }

    fn value<T: FromSql>(&self, name: &str) -> Test<T> {
        let index = self
            .columns
            .iter()
            .position(|column| column.name == name)
            .ok_or_else(|| format!("no column {name}"))?;
        let value = self.cells.get(index).ok_or("missing cell")?;
        Ok(T::column_result(ValueRef::from(value))?)
    }
}

impl Table {
    fn read(db: &Connection, table: &str) -> Test<Self> {
        let mut shape = db.prepare("SELECT name,pk FROM pragma_table_info(?) ORDER BY cid")?;
        let mut columns = shape
            .query_map([table], |row| {
                Ok(Column {
                    name: row.get(0)?,
                    primary_key: row.get::<_, u32>(1)? != 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if matches!(table, "sqlite_schema" | "sqlite_sequence") {
            columns.insert(
                0,
                Column {
                    name: "rowid".into(),
                    primary_key: true,
                },
            );
        }
        let fields = columns
            .iter()
            .map(|column| column.name.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let keys = columns
            .iter()
            .filter(|column| column.primary_key)
            .map(|column| column.name.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let mut scan = db.prepare(&format!("SELECT {fields} FROM {table} ORDER BY {keys}"))?;
        let rows = scan
            .query_map([], |row| {
                (0..columns.len()).map(|index| row.get(index)).collect()
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Self { columns, rows })
    }

    fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|cells| Row {
            columns: &self.columns,
            cells,
        })
    }

    fn column_index(&self, name: &str) -> Test<usize> {
        self.columns
            .iter()
            .position(|column| column.name == name)
            .ok_or_else(|| format!("missing column {name}").into())
    }

    fn by_id(&self, key: &str, id: i64) -> Test<Row<'_>> {
        for row in self.rows() {
            if row.value::<i64>(key)? == id {
                return Ok(row);
            }
        }
        Err(format!("missing {key} {id}").into())
    }
}

type Tables = BTreeMap<String, Table>;
pub(super) type TableKey = (bool, &'static str);

pub(super) struct Snapshot {
    names: Tables,
    content: Tables,
}

impl Snapshot {
    pub(super) fn read(names: &Connection, content: &Connection) -> Test<Self> {
        fn read(db: &Connection, kind: ImageKind) -> Test<Tables> {
            kind.tables()
                .map(|(table, _)| table)
                .chain(["sqlite_sequence", "sqlite_schema"])
                .map(|table| Ok((table.into(), Table::read(db, table)?)))
                .collect()
        }
        Ok(Self {
            names: read(names, ImageKind::Names)?,
            content: read(content, ImageKind::Content)?,
        })
    }

    pub(super) fn tables() -> impl Iterator<Item = TableKey> {
        [ImageKind::Names, ImageKind::Content]
            .into_iter()
            .flat_map(|kind| {
                kind.tables()
                    .map(|(table, _)| table)
                    .chain(["sqlite_sequence", "sqlite_schema"])
                    .map(move |table| (kind == ImageKind::Content, table))
            })
    }

    pub(super) fn nonempty_tables(&self) -> impl Iterator<Item = TableKey> + '_ {
        Self::tables().filter(|&(content, table)| {
            let tables = if content { &self.content } else { &self.names };
            tables
                .get(table)
                .is_some_and(|table| !table.rows.is_empty())
        })
    }

    fn names(&self, table: &str) -> Test<&Table> {
        self.names
            .get(table)
            .ok_or_else(|| format!("missing names table {table}").into())
    }

    fn content(&self, table: &str) -> Test<&Table> {
        self.content
            .get(table)
            .ok_or_else(|| format!("missing content table {table}").into())
    }

    pub(super) fn compare(&self, pair: &ImagePair) -> Test {
        let versions = self
            .names("Versions")?
            .rows()
            .map(version)
            .collect::<Test<Vec<_>>>()?;
        assert_eq!(
            pair.names()
                .versions()?
                .rows()
                .collect::<Result<Vec<_>>>()?,
            versions
        );
        let ends = self
            .names("Ends")?
            .rows()
            .map(|row| Ok((row.value("entry_id")?, row.value("last_version")?)))
            .collect::<Test<BTreeMap<i64, i64>>>()?;
        let mut live_contents = BTreeSet::new();
        let mut live_sets = BTreeSet::new();
        for v in &versions {
            if v.completed_at.is_none() {
                refused(
                    pair.names().entries(v.id),
                    "Versions",
                    "kept completed version",
                );
                continue;
            }
            let mut expected = Vec::new();
            for row in self.names("Entries")?.rows() {
                let id = row.value("entry_id")?;
                let first = row.value::<i64>("first_version")?;
                if first > v.id || ends.get(&id).is_some_and(|&last| last < v.id) {
                    continue;
                }
                let entry = self.entry(row, v)?;
                live_contents.extend(entry.content_id);
                live_sets.extend(entry.attrs_id);
                expected.push(entry);
            }
            assert_eq!(
                pair.names()
                    .entries(v.id)?
                    .rows()
                    .collect::<Result<Vec<_>>>()?,
                expected
            );
        }
        for set in self.content("AttributeSets")?.rows() {
            let id = set.value::<i64>("set_id")?;
            let live = live_sets.contains(&id);
            assert_eq!(
                pair.attribute_data(id)?,
                live.then(|| set.value("data")).transpose()?
            );
            let mut expected = Vec::new();
            for binding in self.content("AttributeContents")?.rows() {
                if live && binding.value::<i64>("set_id")? == id {
                    let content = binding.value("content_id")?;
                    live_contents.insert(content);
                    expected.push((binding.value("item")?, content));
                }
            }
            if live {
                assert_eq!(
                    pair.indirect_attributes(id)?
                        .rows()
                        .collect::<Result<Vec<_>>>()?,
                    expected
                );
            } else {
                refused(
                    pair.indirect_attributes(id),
                    "AttributeSets",
                    "live attribute set ID",
                );
            }
        }
        let losses = self
            .content("LostChunks")?
            .rows()
            .map(|row| {
                Ok((
                    row.value("chunk_id")?,
                    (row.value("accepted_at")?, row.value("shown_version")?),
                ))
            })
            .collect::<Test<BTreeMap<i64, (i64, i64)>>>()?;
        assert_eq!(
            pair.accepted_losses()?.rows().collect::<Result<Vec<_>>>()?,
            losses
                .iter()
                .map(|(&id, &(time, shown))| (id, time, shown))
                .collect::<Vec<_>>()
        );
        self.compare_contents(pair, &live_contents, &losses)?;
        self.compare_pieces(pair)
    }

    fn entry(&self, row: Row<'_>, version: &Version) -> Test<Entry> {
        let path = self
            .names("Paths")?
            .by_id("path_id", row.value("path_id")?)?;
        let path = OsString::from_vec(path.value("path")?);
        let name = OsString::from_vec(row.value("name")?);
        let mut resolved = std::path::PathBuf::from(path);
        if !name.is_empty() {
            resolved.push(&name);
        }
        let owner = |column| -> Test<Option<OsString>> {
            row.value::<Option<i64>>(column)?
                .map(|id| {
                    let record = self.names("Names")?.by_id("name_id", id)?;
                    Ok(OsString::from_vec(record.value("name")?))
                })
                .transpose()
        };
        Ok(Entry {
            id: row.value("entry_id")?,
            path: resolved,
            name,
            kind: row.value("kind")?,
            content_id: row.value("content_id")?,
            size: row
                .value::<Option<i64>>("size")?
                .map(u64::try_from)
                .transpose()?,
            target: row
                .value::<Option<Vec<u8>>>("target")?
                .map(|os| OsString::from_vec(os).into()),
            rdev_major: row.value("rdev_major")?,
            rdev_minor: row.value("rdev_minor")?,
            mode: row.value("mode")?,
            uid: row.value("uid")?,
            gid: row.value("gid")?,
            user_name: owner("user_name_id")?,
            group_name: owner("group_name_id")?,
            mtime: (row.value("mtime_sec")?, row.value("mtime_nsec")?),
            btime: row
                .value::<Option<i64>>("btime_sec")?
                .zip(row.value("btime_nsec")?),
            flags: row
                .value::<Option<i64>>("flags")?
                .map(|v| u64::from_ne_bytes(v.to_ne_bytes())),
            state: row.value("state")?,
            link_group: row.value("link_group")?,
            attrs_id: row.value("attrs_id")?,
            attrs_state: row.value("attrs_state")?,
            acl_state: row.value("acl_state")?,
            flags_state: row.value("flags_state")?,
            system: version.system.clone(),
        })
    }

    fn compare_contents(
        &self,
        pair: &ImagePair,
        ids: &BTreeSet<i64>,
        losses: &BTreeMap<i64, (i64, i64)>,
    ) -> Test {
        let mut live_chunks = BTreeSet::new();
        for row in self.content("Contents")?.rows() {
            let id = row.value("content_id")?;
            if !ids.contains(&id) {
                assert_eq!(pair.content(id)?, None);
                refused(pair.chunks(id), "Contents", "live content ID");
                continue;
            }
            let profile = row.value("profile")?;
            let mut expected = Vec::new();
            let content = match row.value::<u8>("form")? {
                0 => Content::Empty { profile },
                1 => {
                    let chunk_id = row.value("chunk_id")?;
                    expected.push(self.chunk(chunk_id, 0, 0, losses)?);
                    Content::Single {
                        profile,
                        chunk_id,
                        size: row.unsigned("size")?,
                    }
                }
                2 => {
                    for item in self.content("ContentChunks")?.rows() {
                        if item.value::<i64>("content_id")? == id {
                            expected.push(self.chunk(
                                item.value("chunk_id")?,
                                item.unsigned("seq")?,
                                item.unsigned("offset")?,
                                losses,
                            )?);
                        }
                    }
                    Content::Multiple {
                        profile,
                        size: row.unsigned("size")?,
                        chunks: row.unsigned("chunks")?,
                        hash: row.value("hash")?,
                    }
                }
                _ => return Err("unknown content form".into()),
            };
            assert_eq!(pair.content(id)?, Some(content));
            assert_eq!(
                pair.chunks(id)?.rows().collect::<Result<Vec<_>>>()?,
                expected
            );
            live_chunks.extend(expected.into_iter().map(|chunk| chunk.id));
        }
        for chunk in self.content("Chunks")?.rows() {
            let id = chunk.value("chunk_id")?;
            if live_chunks.contains(&id) {
                assert_eq!(
                    pair.locations(id)?.rows().collect::<Result<Vec<_>>>()?,
                    self.locations(id)?
                );
            } else {
                refused(pair.locations(id), "Chunks", "live chunk ID");
            }
        }
        Ok(())
    }

    fn chunk(
        &self,
        id: i64,
        sequence: u64,
        offset: u64,
        losses: &BTreeMap<i64, (i64, i64)>,
    ) -> Test<Chunk> {
        let row = self.content("Chunks")?.by_id("chunk_id", id)?;
        Ok(Chunk {
            id,
            sequence,
            offset,
            hash: row.value("hash")?,
            size: row.unsigned("size")?,
            accepted_at: losses.get(&id).map(|&(time, _)| time),
        })
    }

    fn locations(&self, chunk: i64) -> Test<Vec<Location>> {
        let mut locations = Vec::new();
        for pack in self.content("Packs")?.rows() {
            let pack_id = pack.value("pack_id")?;
            for item in self.content("PackEntries")?.rows() {
                if item.value::<i64>("pack_id")? != pack_id {
                    continue;
                }
                let encoding_id = item.value("enc_id")?;
                let encoding = self.content("Encodings")?.by_id("enc_id", encoding_id)?;
                if encoding.value::<i64>("chunk_id")? != chunk {
                    continue;
                }
                let key_id = encoding.value("key_id")?;
                let key = self.content("Keys")?.by_id("key_id", key_id)?;
                let session_id = key.value("session_id")?;
                let session = self.content("Sessions")?.by_id("session_id", session_id)?;
                locations.push(Location {
                    encoding_id,
                    key_id,
                    session_id,
                    pack_id,
                    key_ident: key.value("ident")?,
                    session_ident: session.value("ident")?,
                    sequence: encoding.unsigned("seq")?,
                    codec: encoding.value("codec")?,
                    encoding_len: encoding.unsigned("enc_len")?,
                    encoding_hash: encoding.value("enc_hash")?,
                    pack_hash: pack.value("hash")?,
                    pack_len: pack.unsigned("len")?,
                    offset: item.unsigned("offset")?,
                });
            }
        }
        Ok(locations)
    }

    fn compare_pieces(&self, pair: &ImagePair) -> Test {
        let objects = self.content("CatalogObjects")?;
        for manifest in objects.rows() {
            if manifest.value::<String>("kind")? != "manifest" {
                continue;
            }
            let head = RetainedHead {
                destination: manifest.value("dest_id")?,
                generation: manifest.value("first_gen")?,
                manifest_hash: manifest.value("hash")?,
                manifest_len: manifest.value("len")?,
            };
            let mut expected = Vec::new();
            for piece in objects.rows() {
                if piece.value::<String>("kind")? == "piece"
                    && piece.value::<i64>("dest_id")? == head.destination
                    && (piece.value("first_gen")?..=piece.value("last_gen")?)
                        .contains(&head.generation)
                {
                    expected.push(CatalogPiece {
                        hash: piece.value("hash")?,
                        len: piece.unsigned("len")?,
                    });
                }
            }
            assert_eq!(
                pair.retained_pieces(&head)?
                    .rows()
                    .collect::<Result<Vec<_>>>()?,
                expected
            );
        }
        Ok(())
    }
}

fn version(row: Row<'_>) -> Test<Version> {
    Ok(Version {
        id: row.value("version_id")?,
        started_at: row.value("started_at")?,
        scanned_at: row.value("scanned_at")?,
        completed_at: row.value("completed_at")?,
        as_of: row.value("as_of")?,
        label: row.value("label")?,
        pinned: row.value("pinned")?,
        system: row.value("system")?,
        files_read: row.unsigned("files_read")?,
        files_carried: row.unsigned("files_carried")?,
        files_unread: row.unsigned("files_unread")?,
        files_torn: row.unsigned("files_torn")?,
        meta_omitted: row.unsigned("meta_omitted")?,
    })
}

pub(super) struct Mutation {
    pub(super) stored: bool,
    pub(super) description: String,
    pub(super) acceptance: Option<bool>,
}

const REPORT_COUNTERS: [&str; 5] = [
    "files_read",
    "files_carried",
    "files_unread",
    "files_torn",
    "meta_omitted",
];
const ENTRY_NAME_REFERENCES: [&str; 3] = ["path_id", "user_name_id", "group_name_id"];

#[derive(Clone, Copy)]
pub(super) enum MutationTarget {
    Any(TableKey),
    ReportCounter,
    ExpiredEntryReference,
}

impl MutationTarget {
    fn table(self) -> TableKey {
        match self {
            Self::Any(table) => table,
            Self::ReportCounter => (false, "Versions"),
            Self::ExpiredEntryReference => (false, "Entries"),
        }
    }

    fn cell(self, before: &Snapshot, rows: &Table, rng: &mut StdRng) -> Test<(usize, usize)> {
        match self {
            Self::Any((_, table)) => {
                let first = usize::from(matches!(table, "sqlite_schema" | "sqlite_sequence"));
                Ok((
                    rng.random_range(0..rows.rows.len()),
                    rng.random_range(first..rows.columns.len()),
                ))
            }
            Self::ReportCounter => {
                let column = REPORT_COUNTERS.choose(rng).ok_or("report counter column")?;
                Ok((
                    rng.random_range(0..rows.rows.len()),
                    rows.column_index(column)?,
                ))
            }
            Self::ExpiredEntryReference => {
                let mut expired = Vec::new();
                for (index, entry) in rows.rows().enumerate() {
                    if before.entry_is_expired(entry)? {
                        expired.push(index);
                    }
                }
                let row = *expired.choose(rng).ok_or("expired entry")?;
                let column = ENTRY_NAME_REFERENCES
                    .choose(rng)
                    .ok_or("entry reference column")?;
                Ok((row, rows.column_index(column)?))
            }
        }
    }
}

impl Snapshot {
    fn entry_is_expired(&self, entry: Row<'_>) -> Test<bool> {
        let id: i64 = entry.value("entry_id")?;
        let first: i64 = entry.value("first_version")?;
        let mut last = i64::MAX;
        for end in self.names("Ends")?.rows() {
            if end.value::<i64>("entry_id")? == id {
                last = end.value("last_version")?;
                break;
            }
        }
        for version in self.names("Versions")?.rows() {
            if version.value::<Option<i64>>("completed_at")?.is_some()
                && (first..=last).contains(&version.value("version_id")?)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn predict(
        &self,
        table: &str,
        row: Row<'_>,
        column: &str,
        value: &Value,
    ) -> Test<Option<bool>> {
        if table == "Versions" && REPORT_COUNTERS.contains(&column) {
            return Ok(match value {
                Value::Integer(value) => Some(*value >= 0),
                Value::Blob(_) | Value::Null => Some(false),
                // SQLite may coerce numeric strings and real numbers on insert.
                _ => None,
            });
        }
        if table == "Entries"
            && ENTRY_NAME_REFERENCES.contains(&column)
            && self.entry_is_expired(row)?
        {
            return Ok(match value {
                Value::Integer(value) => Some(*value > 0),
                Value::Null => Some(column != "path_id"),
                Value::Blob(_) => Some(false),
                _ => None,
            });
        }
        Ok(None)
    }
}

pub(super) fn mutate(
    before: &Snapshot,
    names: &Connection,
    content: &Connection,
    target: MutationTarget,
    rng: &mut StdRng,
) -> Test<Mutation> {
    let (is_content, table) = target.table();
    let (db, rows) = if is_content {
        (content, before.content(table)?)
    } else {
        (names, before.names(table)?)
    };
    let (row_index, index) = target.cell(before, rows, rng)?;
    let cells = rows.rows.get(row_index).ok_or("mutation row")?;
    let column = &rows.columns.get(index).ok_or("mutation column")?.name;
    let old = cells.get(index).ok_or("old cell")?;
    let new = loop {
        let value = if matches!(target, MutationTarget::Any(_)) {
            random_value(rng, old)
        } else {
            Value::Integer(rng.random_range(-1_000_000..=1_000_000))
        };
        if value != *old {
            break value;
        }
    };
    let mut condition = Vec::new();
    let mut args = vec![&new];
    for (column, value) in rows.columns.iter().zip(cells) {
        if column.primary_key {
            condition.push(format!("{} IS ?", column.name));
            args.push(value);
        }
    }
    let update = format!(
        "UPDATE {table} SET {column}=? WHERE {}",
        condition.join(" AND ")
    );
    let description = format!(
        "{table} row {row_index}, {column} changed from {:?} to {:?}",
        old.data_type(),
        new.data_type()
    );
    if table == "sqlite_schema" {
        db.execute_batch("PRAGMA writable_schema=ON;")?;
    }
    let result = db.execute(&update, rusqlite::params_from_iter(&args));
    if table == "sqlite_schema" {
        db.execute_batch("PRAGMA writable_schema=RESET;")?;
    }
    let result = if result.as_ref().is_err_and(|e| {
        matches!(e, rusqlite::Error::SqliteFailure(code, _) if code.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_DATATYPE)
    }) {
        // Materialize wrong serial types while restoring the original DDL
        // before admission. Rowid and primary-key constraints still apply.
        let ddl: String = db.query_one("SELECT sql FROM sqlite_schema WHERE name=?", [table], |row| row.get(0))?;
        let permissive = ddl.replace(" STRICT, ", " ").replace(" STRICT", "");
        replace_schema(db, table, &permissive)?;
        let result = db.execute(&update, rusqlite::params_from_iter(&args));
        replace_schema(db, table, &ddl)?;
        result
    } else {
        result
    };
    match result {
        Ok(count) => {
            assert_eq!(count, 1, "{description}");
            Ok(Mutation {
                description,
                stored: true,
                acceptance: before.predict(
                    table,
                    Row {
                        columns: &rows.columns,
                        cells,
                    },
                    column,
                    &new,
                )?,
            })
        }
        Err(e)
            if matches!(
                e.sqlite_error_code(),
                Some(ErrorCode::ConstraintViolation | ErrorCode::TypeMismatch)
            ) =>
        {
            Ok(Mutation {
                description,
                stored: false,
                acceptance: Some(true),
            })
        }
        Err(e) => Err(format!("{description}: {e}").into()),
    }
}

fn replace_schema(db: &Connection, table: &str, ddl: &str) -> Test {
    db.execute_batch("PRAGMA writable_schema=ON;")?;
    db.execute(
        "UPDATE sqlite_schema SET sql=? WHERE name=?",
        params![ddl, table],
    )?;
    db.execute_batch("PRAGMA writable_schema=RESET;")?;
    Ok(())
}

fn random_value(rng: &mut StdRng, old: &Value) -> Value {
    let kind = if rng.random_bool(0.55) {
        old.data_type()
    } else {
        match rng.random_range(0..5) {
            0 => Type::Null,
            1 => Type::Integer,
            2 => Type::Real,
            3 => Type::Text,
            _ => Type::Blob,
        }
    };
    match kind {
        Type::Null => Value::Null,
        Type::Integer => Value::Integer(if rng.random() {
            rng.random()
        } else {
            rng.random_range(-16..=32)
        }),
        Type::Real => Value::Real(rng.random_range(-256.0..256.0)),
        Type::Text => Value::Text(
            (0..rng.random_range(0..40))
                .map(|_| rng.random::<char>())
                .collect(),
        ),
        Type::Blob => {
            let len = match old {
                Value::Blob(bytes) if rng.random() => bytes.len(),
                _ => rng.random_range(0..80),
            };
            Value::Blob((0..len).map(|_| rng.random()).collect())
        }
    }
}
