use std::{
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
    time::{Duration, Instant},
};

use rusqlite::{
    Connection, ErrorCode, OpenFlags, PrepFlags, Statement, config::DbConfig, limits::Limit,
    types::ValueRef,
};
use subtle::ConstantTimeEq as _;

use super::{AdmissionOptions, Refusal, Result, checked, local, refuse, reject, require, sql};

const PAGE: u64 = 4096;
const MAX_PAGES: u64 = 1 << 28;
const CACHE: i32 = -8192;
const PAGE_BYTES: usize = 4096;
const MAX_SCHEMA_SQL: u64 = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageKind {
    Names,
    Content,
}

impl ImageKind {
    const fn schema(self) -> &'static str {
        match self {
            Self::Names => include_str!("names.sql"),
            Self::Content => include_str!("content.sql"),
        }
    }

    const fn alias(self) -> &'static str {
        match self {
            Self::Names => "n",
            Self::Content => "c",
        }
    }

    const fn attached(self) -> &'static str {
        match self {
            Self::Names => "ATTACH ? AS n",
            Self::Content => "ATTACH ? AS c",
        }
    }

    pub(super) fn tables(self) -> impl Iterator<Item = (&'static str, &'static str)> {
        self.schema().split(';').filter_map(|ddl| {
            let ddl = ddl.trim();
            let (table, _) = ddl.strip_prefix("CREATE TABLE ")?.split_once(' ')?;
            Some((table, ddl))
        })
    }

    fn autoincrement(self) -> impl Iterator<Item = &'static str> {
        self.tables()
            .filter_map(|(table, ddl)| ddl.contains("AUTOINCREMENT").then_some(table))
    }
}

/// Create the schema of an empty image in a new file, ready for the writer
/// to populate. The returned writer connection has secure deletion enabled.
///
/// # Errors
/// Refuses existing files and reports filesystem or SQLite failures.
pub fn create_empty(path: &Path, kind: ImageKind) -> Result<Connection> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = local(directory.canonicalize(), "create image")?;
    let path = directory.join(path.file_name().ok_or(Refusal::Local {
        operation: "create image",
    })?);
    let staged = local(tempfile::NamedTempFile::new_in(&directory), "create image")?;
    let db = writer(staged.path())?;
    sql(db.execute_batch(
        "PRAGMA page_size=4096;
         PRAGMA auto_vacuum=NONE;
         PRAGMA encoding='UTF-8';
         PRAGMA journal_mode=DELETE;",
    ))?;
    sql(db.execute_batch("BEGIN"))?;
    sql(db.execute_batch(kind.schema()))?;
    sql(db.execute_batch("COMMIT"))?;
    local(db.close(), "create image")?;
    local(staged.persist_noclobber(&path), "create image")?;
    writer(&path)
}

fn writer(path: &Path) -> Result<Connection> {
    let db = checked(
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ),
        "image",
        "create image",
    )?;
    sql(db.execute_batch("PRAGMA secure_delete=ON; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON;"))?;
    Ok(db)
}

pub(super) fn prepare<'a>(db: &'a Connection, sql: &str) -> rusqlite::Result<Statement<'a>> {
    db.prepare_with_flags(sql, PrepFlags::SQLITE_PREPARE_NO_VTAB)
}

pub(super) fn scratch(path: &Path) -> Result<Connection> {
    let db = sql(Connection::open(path.join("indexes.sqlite")))?;
    // Defensive mode prevents changing journal mode to OFF. This database
    // holds disposable indexes, so partial writes can be discarded on error.
    let mode: String = sql(db.query_one("PRAGMA main.journal_mode=OFF", [], |r| r.get(0)))?;
    if mode != "off" {
        return Err(Refusal::Local {
            operation: "scratch journal mode",
        });
    }
    for (option, state) in [
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        sql(db.set_db_config(option, state))?;
    }
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
        (Limit::SQLITE_LIMIT_ATTACHED, 2),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ] {
        sql(db.set_limit(limit, value))?;
    }
    sql(db.execute_batch(
        "PRAGMA temp_store=FILE;
         PRAGMA temp.cache_size=-2048;
         PRAGMA main.cache_size=-8192;
         PRAGMA automatic_index=OFF;
         PRAGMA mmap_size=0;",
    ))?;
    Ok(db)
}

fn input_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

fn word(header: &[u8], offset: usize) -> Option<u32> {
    let bytes = header.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn snapshot(source: &Path, copy: &Path, digest: Option<[u8; 32]>) -> Result<u64> {
    let mut input = local(input_file(source), "open input")?;
    let meta = local(input.metadata(), "input extent")?;
    let len = meta.len();
    require(
        meta.is_file() && (PAGE..=PAGE * MAX_PAGES).contains(&len) && len % PAGE == 0,
        "image",
        "input extent",
    )?;
    let mut header = [0; 100];
    local(input.read_exact(&mut header), "read input header")?;
    require(header.starts_with(b"SQLite format 3\0"), "image", "header")?;
    require(
        header.get(16..20) == Some(&[0x10, 0, 1, 1])
            && header.get(21..24) == Some(&[64, 32, 32])
            && word(&header, 44) == Some(4)
            && word(&header, 52) == Some(0)
            && word(&header, 56) == Some(1)
            && word(&header, 64) == Some(0),
        "image",
        "SQLite settings",
    )?;
    let pages = len / PAGE;
    require(
        word(&header, 24) == word(&header, 92) && word(&header, 28).map(u64::from) == Some(pages),
        "image",
        "page count",
    )?;
    let freelist = word(&header, 36)
        .map(u64::from)
        .ok_or(refuse("image", "freelist"))?;
    let trunk = word(&header, 32)
        .map(u64::from)
        .ok_or(refuse("image", "freelist"))?;
    require(
        (freelist == 0 && trunk == 0)
            || ((2..=pages).contains(&trunk) && (1..pages).contains(&freelist)),
        "image",
        "freelist",
    )?;
    let mut output = local(
        OpenOptions::new().write(true).create_new(true).open(copy),
        "scratch copy",
    )?;
    let mut output = Snapshot {
        file: &mut output,
        hash: digest.map(|_| blake3::Hasher::new()),
    };
    local(output.write_all(&header), "scratch copy")?;
    let tail = len - 100;
    let copied = local(
        io::copy(&mut input.take(tail + 1), &mut output),
        "scratch copy",
    )?;
    require(copied == tail, "image", "input extent")?;
    if let Some((expected, hash)) = digest.zip(output.hash) {
        require(
            bool::from(expected.ct_eq(hash.finalize().as_bytes())),
            "image",
            "manifest digest",
        )?;
    }
    Ok(pages)
}

struct Snapshot<'a> {
    file: &'a mut File,
    hash: Option<blake3::Hasher>,
}

impl io::Write for Snapshot<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = self.file.write(data)?;
        if let Some(hash) = &mut self.hash {
            hash.update(data.get(..len).ok_or(io::ErrorKind::InvalidData)?);
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

// SQLite loads sqlite_schema during ATTACH. Check its table B-tree and
// bound the number of records and the stored SQL before opening it.
fn schema_extent(copy: &Path, pages: u64, kind: ImageKind) -> Result<()> {
    const TABLE: &str = "image";
    const RULE: &str = "schema extent";
    let mut file = local(File::open(copy), "read scratch schema")?;
    let maximum = kind.tables().count() + 1;
    let mut pending = vec![1_u32];
    let mut visited = Vec::new();
    let mut leaves = 0_usize;
    let mut page = [0_u8; PAGE_BYTES];
    let mut usable = PAGE_BYTES;
    while let Some(number) = pending.pop() {
        require(
            (1..=pages).contains(&u64::from(number))
                && !visited.contains(&number)
                && visited.len() <= maximum * 2,
            TABLE,
            RULE,
        )?;
        visited.push(number);
        local(
            file.seek(SeekFrom::Start((u64::from(number) - 1) * PAGE)),
            "read scratch schema",
        )?;
        local(file.read_exact(&mut page), "read scratch schema")?;
        let start = if number == 1 {
            usable -= usize::from(*page.get(20).ok_or(refuse(TABLE, RULE))?);
            100
        } else {
            0
        };
        let page = page.get(..usable).ok_or(refuse(TABLE, RULE))?;
        let header = page.get(start..).ok_or(refuse(TABLE, RULE))?;
        let leaf = match header.first() {
            Some(13) => true,
            Some(5) => false,
            _ => return Err(refuse(TABLE, RULE)),
        };
        let count = usize::from(half(header, 3).ok_or(refuse(TABLE, RULE))?);
        require(count <= maximum, TABLE, RULE)?;
        if leaf {
            leaves += count;
            require(leaves <= maximum, TABLE, RULE)?;
        } else {
            pending.push(word(header, 8).ok_or(refuse(TABLE, RULE))?);
        }
        let pointers = if leaf { 8 } else { 12 };
        for cell in 0..count {
            let offset = usize::from(half(header, pointers + 2 * cell).ok_or(refuse(TABLE, RULE))?);
            if leaf {
                let mut cell = page.get(offset..).ok_or(refuse(TABLE, RULE))?;
                let payload = varint(&mut cell).ok_or(refuse(TABLE, RULE))?;
                require(payload <= pages * PAGE, TABLE, RULE)?;
                let sql_bytes =
                    schema_sql_length(cell, payload, usable).ok_or(refuse(TABLE, RULE))?;
                require(sql_bytes <= MAX_SCHEMA_SQL, TABLE, "schema SQL length")?;
                require(payload <= MAX_SCHEMA_SQL + PAGE, TABLE, RULE)?;
            } else {
                pending.push(word(page, offset).ok_or(refuse(TABLE, RULE))?);
            }
        }
        require(pending.len() <= maximum, TABLE, RULE)?;
    }
    Ok(())
}

fn schema_sql_length(mut cell: &[u8], payload: u64, usable: usize) -> Option<u64> {
    varint(&mut cell)?; // rowid
    // A table leaf keeps at least this many payload bytes on its own page
    // when the record overflows. The five serial types fit in that prefix.
    let min_local = (usable - 12) * 32 / 255 - 23;
    let available = cell.len().min(min_local);
    let prefix = cell.get(..available.min(usize::try_from(payload).ok()?))?;
    let mut record = prefix;
    let header_len = usize::try_from(varint(&mut record)?).ok()?;
    let start = prefix.len() - record.len();
    let mut header = prefix.get(start..header_len)?;
    for _ in 0..4 {
        varint(&mut header)?;
    }
    let serial = varint(&mut header)?;
    // The fifth column is TEXT, whose odd serial type encodes its byte length.
    (header.is_empty() && serial >= 13 && serial % 2 == 1).then(|| (serial - 13) / 2)
}

fn half(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for (index, &byte) in bytes.iter().take(9).enumerate() {
        if index == 8 {
            *bytes = bytes.get(9..)?;
            return Some(value << 8 | u64::from(byte));
        }
        value = value << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            *bytes = bytes.get(index + 1..)?;
            return Some(value);
        }
    }
    None
}

fn readonly_uri(path: &Path) -> Result<String> {
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.') {
            uri.push(char::from(byte));
        } else {
            local(write!(uri, "%{byte:02X}"), "scratch URI")?;
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

pub(super) fn admit(
    db: &mut Connection,
    source: &Path,
    digest: Option<[u8; 32]>,
    scratch: &Path,
    kind: ImageKind,
    pinned: &[u8; 32],
    options: AdmissionOptions,
) -> Result<()> {
    let alias = kind.alias();
    let copy = scratch.join(format!("{alias}.sqlite"));
    let pages = snapshot(source, &copy, digest)?;
    schema_extent(&copy, pages, kind)?;
    let copy = local(copy.canonicalize(), "scratch copy")?;
    checked(
        db.execute(kind.attached(), [readonly_uri(&copy)?]),
        "image",
        "schema attachment",
    )?;
    require(sql(db.is_readonly(alias))?, "image", "read-only attachment")?;
    sql(db.execute_batch(&format!(
        "PRAGMA {alias}.cache_size={CACHE}; PRAGMA {alias}.mmap_size=0;"
    )))?;
    check_schema(db, kind)?;
    let page_count: i64 =
        sql(db.query_row(&format!("PRAGMA {alias}.page_count"), [], |row| row.get(0)))?;
    let auto_vacuum: i64 =
        sql(db.query_row(&format!("PRAGMA {alias}.auto_vacuum"), [], |row| row.get(0)))?;
    require(
        u64::try_from(page_count) == Ok(pages),
        "image",
        "page count",
    )?;
    require(auto_vacuum == 0, "image", "SQLite settings")?;
    check_lengths(db, kind)?;
    check_ordered_integers(db, kind)?;
    integrity(
        db,
        alias,
        options
            .integrity_timeout
            .unwrap_or_else(|| Duration::from_secs(pages / 256 + 5)),
    )?;
    check_text(db, kind)?;
    check_meta(db, kind, pinned)
}

fn integrity(db: &mut Connection, alias: &str, timeout: Duration) -> Result<()> {
    let started = Instant::now();
    checked(
        db.progress_handler(1_000, Some(move || started.elapsed() >= timeout)),
        "image",
        "integrity check",
    )?;
    let status = db.query_one(&format!("PRAGMA {alias}.integrity_check(1)"), [], |row| {
        Ok(row.get_ref(0)?.as_str()? == "ok")
    });
    sql(db.progress_handler(0, None::<fn() -> bool>))?;
    if status
        .as_ref()
        .is_err_and(|e| e.sqlite_error_code() == Some(ErrorCode::OperationInterrupted))
        || (matches!(status, Ok(true)) && started.elapsed() >= timeout)
    {
        return Err(Refusal::IntegrityTimeout);
    }
    require(
        checked(status, "image", "integrity check")?,
        "image",
        "integrity check",
    )
}

fn ddl_eq(stored: &str, expected: &str) -> bool {
    let whitespace = [' ', '\t', '\n', '\r'];
    let stored = stored.trim_end_matches(whitespace);
    stored
        .strip_suffix(';')
        .unwrap_or(stored)
        .split(whitespace)
        .filter(|word| !word.is_empty())
        .eq(expected.split_ascii_whitespace())
}

fn check_schema(db: &Connection, kind: ImageKind) -> Result<()> {
    let mut expected = kind.tables();
    let mut stmt = checked(
        prepare(
            db,
            &format!(
                "SELECT type,name,tbl_name,sql FROM {}.sqlite_schema ORDER BY rowid",
                kind.alias()
            ),
        ),
        "image",
        "schema",
    )?;
    let mut rows = checked(stmt.query([]), "image", "schema")?;
    let mut sequence = false;
    while let Some(row) = checked(rows.next(), "image", "schema")? {
        let text = |i| {
            checked(
                row.get_ref(i).and_then(|value| Ok(value.as_str()?)),
                "image",
                "schema",
            )
        };
        let name = text(1)?;
        require(text(0)? == "table" && name == text(2)?, "image", "schema")?;
        if name == "sqlite_sequence" {
            require(
                !sequence && ddl_eq(text(3)?, "CREATE TABLE sqlite_sequence(name,seq)"),
                "image",
                "schema",
            )?;
            sequence = true;
        } else {
            let (table, ddl) = expected.next().ok_or(refuse("image", "schema"))?;
            require(name == table && ddl_eq(text(3)?, ddl), "image", "schema")?;
        }
    }
    require(sequence && expected.next().is_none(), "image", "schema")
}

fn typed_columns(ddl: &str) -> impl Iterator<Item = (&str, &str)> {
    ddl.split_once('(')
        .map_or("", |(_, body)| body)
        .split(',')
        .filter_map(|part| {
            let mut words = part.split_whitespace();
            let column = words.next()?;
            let kind = words.next()?;
            matches!(kind, "TEXT" | "INTEGER" | "BLOB" | "ANY").then_some((column, kind))
        })
}

fn text_columns(ddl: &str) -> Vec<&str> {
    typed_columns(ddl)
        .filter_map(|(column, kind)| (kind == "TEXT").then_some(column))
        .collect()
}

fn check_lengths(db: &Connection, kind: ImageKind) -> Result<()> {
    // octet_length on a stored column can use the serial type without reading
    // its overflow bytes. Do this before integrity_check can compare any keys.
    let bounds: &[(&str, &str, &str)] = match kind {
        ImageKind::Names => &[
            ("Paths", "path length", "octet_length(path)>65536"),
            ("Names", "name length", "octet_length(name)>65536"),
            ("Entries", "byte name component", "octet_length(name)>65536"),
            ("Entries", "symlink target", "octet_length(target)>65536"),
            ("UnreadRoots", "path length", "octet_length(path)>65536"),
            ("MountPoints", "path length", "octet_length(path)>65536"),
            (
                "Publications",
                "row bounds",
                "octet_length(parent)<>32 OR octet_length(image_commitment)<>32",
            ),
        ],
        ImageKind::Content => &[
            ("AttributeSets", "row bounds", "octet_length(hash)<>32"),
            ("AttributeSets", "data length", "octet_length(data)>8388608"),
            ("Sources", "path length", "octet_length(path)>65536"),
            ("Excludes", "pattern length", "octet_length(pattern)>65536"),
            (
                "Recipients",
                "recipient fields",
                "octet_length(public_key)<>1216",
            ),
            ("Recipients", "recipient state", "octet_length(slot)<>1241"),
            ("Sessions", "row bounds", "octet_length(ident)<>16"),
            (
                "SessionWraps",
                "row bounds",
                "octet_length(enc)<>1120 OR octet_length(wrapped)<>48",
            ),
            ("Keys", "row bounds", "octet_length(ident)<>16"),
            ("Contents", "row bounds", "octet_length(hash)<>32"),
            ("Chunks", "row bounds", "octet_length(hash)<>32"),
            ("Encodings", "row bounds", "octet_length(enc_hash)<>32"),
            ("Packs", "row bounds", "octet_length(hash)<>32"),
            ("Destinations", "row bounds", "octet_length(ident)<>16"),
            ("Destinations", "floor", "octet_length(floor_head)<>32"),
            ("CatalogObjects", "object bounds", "octet_length(hash)<>32"),
        ],
    };
    for &(table, rule, condition) in bounds {
        reject(
            db,
            table,
            rule,
            &format!("SELECT 1 FROM {}.{table} WHERE {condition}", kind.alias()),
        )?;
    }
    for (table, ddl) in kind.tables() {
        let columns = text_columns(ddl);
        if columns.is_empty() {
            continue;
        }
        let too_long = columns
            .iter()
            .map(|column| format!("octet_length({column})>65536"))
            .collect::<Vec<_>>()
            .join(" OR ");
        reject(
            db,
            table,
            "text length",
            &format!("SELECT 1 FROM {}.{table} WHERE {too_long}", kind.alias()),
        )?;
    }
    meta_lengths(db, kind.alias())
}

fn meta_lengths(db: &Connection, alias: &str) -> Result<()> {
    for (rule, condition) in [
        ("value length", "octet_length(value)>32"),
        ("backup ID", "name='backup_id' AND octet_length(value)<>32"),
        (
            "profile",
            "substr(name,1,8)='profile/' AND octet_length(value)<>12",
        ),
    ] {
        reject(
            db,
            "Meta",
            rule,
            &format!("SELECT 1 FROM {alias}.Meta WHERE {condition}"),
        )?;
    }
    Ok(())
}

fn check_ordered_integers(db: &Connection, kind: ImageKind) -> Result<()> {
    // The integrity check can materialize a WITHOUT ROWID record to compare
    // keys. Refuse wrong integer storage classes without reading their bytes.
    for (table, ddl) in kind
        .tables()
        .filter(|(_, ddl)| ddl.contains("WITHOUT ROWID"))
    {
        let wrong_types = typed_columns(ddl)
            .filter(|&(_, kind)| kind == "INTEGER")
            .map(|(column, _)| format!("typeof({column}) NOT IN ('integer','null')"))
            .collect::<Vec<_>>();
        if !wrong_types.is_empty() {
            reject(
                db,
                "image",
                "integrity check",
                &format!(
                    "SELECT 1 FROM {}.{table} WHERE {}",
                    kind.alias(),
                    wrong_types.join(" OR ")
                ),
            )?;
        }
    }
    Ok(())
}

fn check_text(db: &Connection, kind: ImageKind) -> Result<()> {
    // The previous STRICT integrity pass checks storage classes and NULLs.
    // TEXT can still contain invalid UTF-8. Only inspect TEXT columns here.
    for (table, ddl) in kind.tables() {
        let columns = text_columns(ddl);
        if columns.is_empty() {
            continue;
        }
        let query = format!("SELECT {} FROM {}.{table}", columns.join(","), kind.alias());
        let mut stmt = checked(prepare(db, &query), table, "UTF-8 text")?;
        let mut rows = checked(stmt.query([]), table, "UTF-8 text")?;
        while let Some(row) = checked(rows.next(), table, "UTF-8 text")? {
            for index in 0..columns.len() {
                match checked(row.get_ref(index), table, "storage class")? {
                    ValueRef::Text(value) => {
                        std::str::from_utf8(value).map_err(|_| refuse(table, "UTF-8 text"))?;
                    }
                    ValueRef::Null => {}
                    _ => return Err(refuse(table, "storage class")),
                }
            }
        }
    }
    Ok(())
}

fn decimal(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn profile(value: &[u8]) -> bool {
    matches!((word(value,0), word(value,4), word(value,8)),
            (Some(min), Some(avg), Some(max)) if 0 < min && min < avg && avg < max && max <= 4_194_304)
}

fn check_meta(db: &Connection, kind: ImageKind, pinned: &[u8; 32]) -> Result<()> {
    let alias = kind.alias();
    let mut stmt = sql(prepare(db, &format!("SELECT name,value FROM {alias}.Meta")))?;
    let mut rows = sql(stmt.query([]))?;
    let mut required = 0;
    let mut have_profile = false;
    while let Some(row) = sql(rows.next())? {
        let name = checked(row.get_ref(0).and_then(|v| Ok(v.as_str()?)), "Meta", "key")?;
        let value = checked(row.get_ref(1), "Meta", "storage class")?;
        match name {
            "format" => {
                require(value == ValueRef::Integer(1), "Meta", "format")?;
                required += 1;
            }
            "backup_id" => {
                let id = value.as_blob().map_err(|_| refuse("Meta", "backup ID"))?;
                require(bool::from(id.ct_eq(pinned)), "Meta", "backup ID")?;
                required += 1;
            }
            "chunker" => {
                require(value == ValueRef::Text(b"fastcdc"), "Meta", "chunker")?;
                required += 1;
            }
            "created_at" => {
                value
                    .as_i64()
                    .map_err(|_| refuse("Meta", "creation timestamp"))?;
                required += 1;
            }
            "minimum_release" => {
                let release = value
                    .as_str()
                    .map_err(|_| refuse("Meta", "minimum release"))?;
                require(
                    release.split('.').count() == 3 && release.split('.').all(decimal),
                    "Meta",
                    "minimum release",
                )?;
                required += 1;
            }
            "oldest_expired_at" => {
                value
                    .as_i64()
                    .map_err(|_| refuse("Meta", "expiry timestamp"))?;
            }
            _ if name.starts_with("profile/") => {
                let id = name
                    .strip_prefix("profile/")
                    .ok_or(refuse("Meta", "profile"))?;
                require(
                    decimal(id) && id.parse::<i64>().is_ok_and(|id| id > 0),
                    "Meta",
                    "profile",
                )?;
                require(
                    profile(value.as_blob().map_err(|_| refuse("Meta", "profile"))?),
                    "Meta",
                    "profile",
                )?;
                have_profile = true;
            }
            _ if name.starts_with("highwater/") => {
                let table = name
                    .strip_prefix("highwater/")
                    .ok_or(refuse("Meta", "high-water mark"))?;
                require(
                    kind.autoincrement().any(|t| t == table),
                    "Meta",
                    "high-water mark",
                )?;
                require(
                    value
                        .as_i64()
                        .map_err(|_| refuse("Meta", "high-water mark"))?
                        >= 0,
                    "Meta",
                    "high-water mark",
                )?;
            }
            _ => return Err(refuse("Meta", "unknown key")),
        }
    }
    require(required == 5 && have_profile, "Meta", "required keys")?;
    check_highwater(db, kind)
}

fn check_highwater(db: &Connection, kind: ImageKind) -> Result<()> {
    let alias = kind.alias();
    let mut stmt = sql(prepare(
        db,
        &format!("SELECT value FROM {alias}.Meta WHERE name=?"),
    ))?;
    for table in kind.autoincrement() {
        let high: i64 = checked(
            stmt.query_one([format!("highwater/{table}")], |r| r.get(0)),
            "Meta",
            "high-water mark",
        )?;
        let max: i64 = sql(db.query_row(
            &format!("SELECT coalesce(max(rowid),0) FROM {alias}.\"{table}\""),
            [],
            |r| r.get(0),
        ))?;
        require(high >= max, "Meta", "high-water mark")?;
    }
    Ok(())
}

pub(super) fn shared_meta(db: &Connection) -> Result<()> {
    for (left, right) in [("n", "c"), ("c", "n")] {
        reject(
            db,
            "Meta",
            "shared keys and values",
            &format!(
                "SELECT 1 FROM {left}.Meta a LEFT JOIN {right}.Meta b USING (name)
             WHERE (a.name IN ('format','backup_id','chunker','created_at','minimum_release')
                    OR substr(a.name,1,8)='profile/')
               AND (b.name IS NULL OR a.value IS NOT b.value)"
            ),
        )?;
    }
    Ok(())
}

pub(super) fn previous_highwater(
    db: &Connection,
    current_meta: &str,
    previous: &Connection,
    kind: ImageKind,
) -> Result<()> {
    let query = format!("SELECT value FROM {}.Meta WHERE name=?", kind.alias());
    let mut current = sql(prepare(
        db,
        &format!("SELECT value FROM {current_meta} WHERE name=?"),
    ))?;
    let mut earlier = sql(prepare(previous, &query))?;
    for table in kind.autoincrement() {
        let key = format!("highwater/{table}");
        let now: i64 = sql(current.query_one([&key], |r| r.get(0)))?;
        let before: i64 = sql(earlier.query_one([&key], |r| r.get(0)))?;
        require(now >= before, "Meta", "high-water mark decreased")?;
    }
    Ok(())
}
